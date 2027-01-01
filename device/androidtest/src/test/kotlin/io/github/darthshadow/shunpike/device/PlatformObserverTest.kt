package io.github.darthshadow.shunpike.device

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkAddress
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkInfo
import android.os.Build
import android.os.Looper
import android.os.PowerManager
import java.io.IOException
import java.net.InetAddress
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowNetwork
import org.robolectric.shadows.ShadowNetworkCapabilities
import org.robolectric.shadows.ShadowNetworkInfo

private const val STEPS = 4

/**
 * Every sequence of [STEPS] events of the system, delivered to the observer's callbacks and receivers as Android of that
 * API level delivers them, from a start with no network and from a start with one.
 *
 * The reference holds what the system has reported. After each event the last pushed state must say the same, the epoch
 * must have risen exactly with the network snapshot, and a socket is bound to the default network while the cost reads
 * unmetered and refused otherwise.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [24, 36], shadows = [DuplicatingDescriptor::class])
class PlatformObserverTest {
    @Test
    fun everySequenceFollowsTheSystem() {
        for (seeded in listOf(false, true)) {
            forEverySequence(Event.entries, STEPS) { Run(seeded, it).run() }
        }
    }

    // DEFAULT makes a network the default one, A_AGAIN being a new network on A's interface, as after a VPN restart.
    // METERING flips whether it is metered, LINK reports it with another address, LOST takes it away. A callback about
    // a network that is not the default one stands for a late one.
    private enum class Event {
        DEFAULT_A,
        DEFAULT_B,
        DEFAULT_A_AGAIN,
        METERING_A,
        LINK_A,
        LINK_B,
        LOST_A,
        LOST_B,
        DATA_SAVER,
        BATTERY_SAVER,
        REPORT,
        STOP,
    }

    private class Link(val id: Int, val name: String, var metered: Boolean) {
        val network: Network = ShadowNetwork.newInstance(id)
        var host = 2

        fun address() = "10.$id.0.$host"

        fun capabilities(): NetworkCapabilities = ShadowNetworkCapabilities.newInstance().also {
            shadowOf(it).addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            if (!metered) shadowOf(it).addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        }

        fun properties() = LinkProperties().also {
            it.setInterfaceName(name)
            it.addLinkAddress(LinkAddress(InetAddress.getByName(address()), 24))
        }
    }

    private class Run(private val seeded: Boolean, private val history: List<Event>) {
        private val context: Context = RuntimeEnvironment.getApplication()
        private val manager = context.getSystemService(ConnectivityManager::class.java)
        private val connectivity = shadowOf(manager)
        private val power = shadowOf(context.getSystemService(PowerManager::class.java))

        // Network id 1 is also TYPE_WIFI, which is how the shadow finds the active network.
        private val a = Link(1, "wlan0", metered = false)
        private val b = Link(2, "rmnet0", metered = true)
        private val aAgain = Link(3, "wlan0", metered = false)

        // The reference: what the system has reported.
        private var default: Link? = null
        private var metered: Boolean? = null
        private var name = ""
        private val interfaces = sortedMapOf<String, String>()
        private var dataSaver = false
        private var lowPower = false
        private var stopped = false

        // The device's battery saver, which a stopped observer no longer reports.
        private var batterySaver = false

        private var last: JSONObject? = null
        private var forced = false
        private var trace = "seeded=$seeded []"

        private lateinit var observer: PlatformObserver

        fun run() {
            start()
            history.forEachIndexed { index, event ->
                trace = "seeded=$seeded ${history.subList(0, index + 1)}"
                apply(event)
                compare()
            }
            PlatformObserver.stop()
        }

        private fun start() {
            connectivity.setNetworkCallbacksEnabled(false)
            connectivity.clearAllNetworks()
            connectivity.setActiveNetworkInfo(null)
            connectivity.setRestrictBackgroundStatus(ConnectivityManager.RESTRICT_BACKGROUND_STATUS_DISABLED)
            power.setIsPowerSaveMode(false)
            if (seeded) {
                val info = ShadowNetworkInfo.newInstance(
                    NetworkInfo.DetailedState.CONNECTED,
                    ConnectivityManager.TYPE_WIFI,
                    0,
                    true,
                    NetworkInfo.State.CONNECTED,
                )
                // setActiveNetworkInfo puts a Network object of its own under the id, so a's own is added after it: the
                // observer must be given the object whose binds are counted.
                connectivity.setActiveNetworkInfo(info)
                connectivity.addNetwork(a.network, info)
                connectivity.setNetworkCapabilities(a.network, a.capabilities())
                connectivity.setLinkProperties(a.network, a.properties())
                default = a
                metered = a.metered
                name = a.name
                interfaces[a.name] = a.address()
            }
            observer = PlatformObserver.start(context, ::push)
            compare()
        }

        private fun apply(event: Event) {
            when (event) {
                Event.DEFAULT_A -> becomeDefault(a)
                Event.DEFAULT_B -> becomeDefault(b)
                Event.DEFAULT_A_AGAIN -> becomeDefault(aAgain)
                Event.METERING_A -> changeMetering(a)
                Event.LINK_A -> changeLink(a)
                Event.LINK_B -> changeLink(b)
                Event.LOST_A -> lose(a)
                Event.LOST_B -> lose(b)
                Event.DATA_SAVER -> {
                    dataSaver = !dataSaver
                    connectivity.setRestrictBackgroundStatus(
                        if (dataSaver) {
                            ConnectivityManager.RESTRICT_BACKGROUND_STATUS_ENABLED
                        } else {
                            ConnectivityManager.RESTRICT_BACKGROUND_STATUS_DISABLED
                        },
                    )
                    broadcast(ConnectivityManager.ACTION_RESTRICT_BACKGROUND_CHANGED)
                }
                Event.BATTERY_SAVER -> {
                    batterySaver = !batterySaver
                    if (!stopped) lowPower = batterySaver
                    power.setIsPowerSaveMode(batterySaver)
                    broadcast(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
                }
                Event.REPORT -> {
                    forced = !stopped
                    observer.reportNetworkChange()
                    assertFalse("$trace: route_epoch must rise exactly when the snapshot changes", forced)
                }
                Event.STOP -> {
                    PlatformObserver.stop()
                    stopped = true
                }
            }
        }

        // From Android 8 each onAvailable is followed by the network's capabilities and link properties; before that the
        // observer reads both itself.
        private fun becomeDefault(link: Link) {
            if (!stopped) {
                default = link
                metered = link.metered
                name = link.name
            }
            if (Build.VERSION.SDK_INT >= 26) {
                observer.defaultCallback.onAvailable(link.network)
                observer.defaultCallback.onCapabilitiesChanged(link.network, link.capabilities())
                observer.defaultCallback.onLinkPropertiesChanged(link.network, link.properties())
            } else {
                connectivity.setNetworkCapabilities(link.network, link.capabilities())
                connectivity.setLinkProperties(link.network, link.properties())
                observer.defaultCallback.onAvailable(link.network)
            }
        }

        private fun changeMetering(link: Link) {
            link.metered = !link.metered
            if (!stopped && default === link) metered = link.metered
            connectivity.setNetworkCapabilities(link.network, link.capabilities())
            observer.defaultCallback.onCapabilitiesChanged(link.network, link.capabilities())
        }

        private fun changeLink(link: Link) {
            val appears = link.name !in interfaces
            link.host = 5 - link.host
            if (!stopped) {
                interfaces[link.name] = link.address()
                if (default === link) name = link.name
            }
            connectivity.setLinkProperties(link.network, link.properties())
            if (Build.VERSION.SDK_INT < 26 && appears) {
                observer.allNetworks.onAvailable(link.network)
            } else {
                observer.allNetworks.onLinkPropertiesChanged(link.network, link.properties())
            }
            observer.defaultCallback.onLinkPropertiesChanged(link.network, link.properties())
        }

        private fun lose(link: Link) {
            if (!stopped) {
                interfaces.remove(link.name)
                if (default === link) {
                    default = null
                    metered = null
                    name = ""
                }
            }
            observer.allNetworks.onLost(link.network)
            observer.defaultCallback.onLost(link.network)
        }

        private fun broadcast(action: String) {
            context.sendBroadcast(Intent(action))
            shadowOf(Looper.getMainLooper()).idle()
        }

        private fun push(json: String) {
            assertFalse("$trace: a stopped observer must push nothing", stopped)
            val now = JSONObject(json)
            val before = last
            val moved = before == null || forced || snapshot(before) != snapshot(now)
            val epoch = (before?.getLong("route_epoch") ?: 0L) + if (moved) 1 else 0
            assertEquals("$trace: route_epoch must rise exactly when the snapshot changes", epoch, now.getLong("route_epoch"))
            forced = false
            last = now
        }

        private fun snapshot(state: JSONObject) =
            state.getJSONArray("interfaces").toString() + state.getString("default_route_interface")

        private fun compare() {
            val cost = when {
                stopped || metered == null -> "unknown"
                dataSaver || metered == true -> "metered"
                else -> "unmetered"
            }
            val state = checkNotNull(last) { "$trace: nothing was pushed" }
            val want = view(interfaces.map { "${it.key}=${it.value}/24" }, name, cost, lowPower)
            assertEquals("$trace: the state must follow the system's latest report", want, view(state))
            assertEquals("$trace: the state must follow the system's latest report", true, state.getBoolean("foreground"))
            if (cost != "unmetered") {
                val refused = runCatching { PlatformObserver.bindSocket(-1) }.exceptionOrNull()
                assertEquals(
                    "$trace: no socket may be bound while the cost is $cost",
                    IOException("no unmetered default network").toString(),
                    refused.toString(),
                )
            } else {
                val network = shadowOf(checkNotNull(default).network)
                val bound = network.boundSocketCount()
                // Any number will do: the duplicate is a stand-in, and the network's shadow only counts the binds.
                PlatformObserver.bindSocket(0)
                assertEquals("$trace: a socket must be bound to the default network", bound + 1, network.boundSocketCount())
            }
        }

        private fun view(state: JSONObject): String {
            val array = state.getJSONArray("interfaces")
            val entries = (0 until array.length()).map { index ->
                val entry = array.getJSONObject(index)
                val addresses = entry.getJSONArray("addrs")
                entry.getString("name") + "=" + (0 until addresses.length()).joinToString(",") { addresses.getString(it) }
            }
            return view(
                entries,
                state.getString("default_route_interface"),
                state.getString("network_cost"),
                state.getBoolean("low_power"),
            )
        }

        private fun view(entries: List<String>, default: String, cost: String, lowPower: Boolean) =
            "interfaces=${entries.sorted()} default=$default cost=$cost low_power=$lowPower"
    }
}
