package io.github.darthshadow.shunpike.device

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.PowerManager
import org.json.JSONArray
import org.json.JSONObject
import java.net.NetworkInterface

/**
 * Watches the OS's network and battery saver and pushes the state to [sink] as one JSON object, the platform
 * state of the device core: `low_power`, `foreground`, `background_media`, `route_epoch`, `interfaces` and
 * `default_route_interface`.
 *
 * The state is process-wide, so there is one observer per process: [start] returns the running one. The first
 * caller's sink stays. The engine cannot read the interface list on Android (the OS denies it to apps), so each
 * push carries the full snapshot, and `route_epoch` rises exactly when that snapshot changes.
 *
 * The app's manifest needs `ACCESS_NETWORK_STATE`. Battery saver is read on phones and tablets only: a TV
 * has none, so `low_power` stays false there. The engine keeps running in the background on Android, so
 * `foreground` is always true.
 */
class PlatformObserver private constructor(
    private val context: Context,
    private val sink: (String) -> Unit,
) {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    private val power = context.getSystemService(PowerManager::class.java)
    private val hasBatterySaver = !context.packageManager.hasSystemFeature(PackageManager.FEATURE_LEANBACK)

    private val lock = Any()
    private val networks = LinkedHashMap<Network, LinkProperties>()
    private var defaultNetwork: Network? = null
    private var defaultName = ""
    private var lowPower = false
    private var epoch = 0L
    private var lastSnapshot: String? = null

    private val allNetworks = object : ConnectivityManager.NetworkCallback() {
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
            synchronized(lock) { networks[network] = properties }
            changed(false)
        }

        override fun onLost(network: Network) {
            synchronized(lock) { networks.remove(network) }
            changed(false)
        }
    }

    private val defaultCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            synchronized(lock) { defaultNetwork = network }
        }

        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
            synchronized(lock) {
                if (network == defaultNetwork) defaultName = properties.interfaceName.orEmpty()
            }
            changed(false)
        }

        override fun onLost(network: Network) {
            synchronized(lock) {
                if (network == defaultNetwork) {
                    defaultNetwork = null
                    defaultName = ""
                }
            }
            changed(false)
        }
    }

    private val powerReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val now = power.isPowerSaveMode
            synchronized(lock) {
                if (now == lowPower) return
                lowPower = now
                push()
            }
        }
    }

    private fun begin() {
        if (hasBatterySaver) {
            lowPower = power.isPowerSaveMode
            val filter = IntentFilter(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
            if (Build.VERSION.SDK_INT >= 33) {
                context.registerReceiver(powerReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                context.registerReceiver(powerReceiver, filter)
            }
        }
        seed()
        connectivity.registerNetworkCallback(
            NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build(),
            allNetworks,
        )
        connectivity.registerDefaultNetworkCallback(defaultCallback)
        // The callbacks report the networks that exist now too, but they arrive later: the seed gives the engine a
        // usable interface list before its first start, and this push hands it over.
        changed(true)
    }

    // Reads the networks that exist now, so the first state is not empty. The callbacks keep it right afterwards.
    @Suppress("DEPRECATION")
    private fun seed() {
        synchronized(lock) {
            for (network in connectivity.allNetworks) {
                val capabilities = connectivity.getNetworkCapabilities(network) ?: continue
                if (!capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                connectivity.getLinkProperties(network)?.let { networks[network] = it }
            }
            connectivity.activeNetwork?.let { active ->
                defaultNetwork = active
                defaultName = connectivity.getLinkProperties(active)?.interfaceName.orEmpty()
            }
        }
    }

    private fun end() {
        runCatching { connectivity.unregisterNetworkCallback(allNetworks) }
        runCatching { connectivity.unregisterNetworkCallback(defaultCallback) }
        if (hasBatterySaver) runCatching { context.unregisterReceiver(powerReceiver) }
    }

    /**
     * Raises the epoch and pushes though the interface snapshot did not change. For a change the OS does not announce
     * as a network change but the engine must read again, such as the user granting the local network permission.
     */
    fun reportNetworkChange() = changed(force = true)

    /** Raises the epoch and pushes when the interface snapshot changed, or always when [force] is set. */
    private fun changed(force: Boolean) {
        synchronized(lock) {
            val snapshot = snapshotJson()
            if (!force && snapshot == lastSnapshot) return
            lastSnapshot = snapshot
            epoch++
            push()
        }
    }

    // Reads the state and delivers it under the lock that orders the changes, so the sink never sees an older epoch after a
    // newer one. The sink must not block. The caller holds lock.
    private fun push() = sink(stateJson())

    // The interface list and the default route's name, as one string that equals itself exactly when the network did
    // not change. The caller holds lock.
    private fun snapshotJson(): String = JSONObject()
        .put("interfaces", interfaces())
        .put("default_route_interface", defaultName)
        .toString()

    // The caller holds lock.
    private fun stateJson(): String = JSONObject()
        .put("low_power", lowPower)
        .put("foreground", true)
        .put("background_media", false)
        .put("route_epoch", epoch)
        .put("interfaces", interfaces())
        .put("default_route_interface", defaultName)
        .toString()

    // The caller holds lock.
    private fun interfaces(): JSONArray {
        val out = JSONArray()
        val seen = HashSet<String>()
        for (properties in networks.values) {
            val name = properties.interfaceName ?: continue
            if (!seen.add(name)) continue
            val addrs = JSONArray()
            for (link in properties.linkAddresses) {
                // An IPv6 link-local address prints with a zone ("fe80::1%wlan0"); a prefix has none.
                val host = link.address.hostAddress?.substringBefore('%') ?: continue
                addrs.put("$host/${link.prefixLength}")
            }
            out.put(
                JSONObject()
                    .put("name", name)
                    .put("index", indexOf(name, seen.size))
                    .put("mtu", mtuOf(properties))
                    .put("up", true)
                    .put("addrs", addrs),
            )
        }
        return out
    }

    // The OS's index for name, else a stable stand-in: the engine only needs the indexes to differ.
    private fun indexOf(name: String, ordinal: Int): Int =
        runCatching { NetworkInterface.getByName(name)?.index }.getOrNull() ?: (1000 + ordinal)

    private fun mtuOf(properties: LinkProperties): Int {
        val mtu = if (Build.VERSION.SDK_INT >= 29) properties.mtu else 0
        return if (mtu > 0) mtu else DEFAULT_MTU
    }

    companion object {
        private const val DEFAULT_MTU = 1500
        private var instance: PlatformObserver? = null

        /** Starts the observer, or returns the running one. [sink] receives each platform state; it must not block. */
        @JvmStatic
        fun start(context: Context, sink: (String) -> Unit): PlatformObserver = synchronized(this) {
            instance ?: PlatformObserver(context.applicationContext, sink).also {
                instance = it
                it.begin()
            }
        }

        /** [reportNetworkChange] on the running observer; does nothing when none runs. */
        fun reportNetworkChange() {
            synchronized(this) { instance }?.reportNetworkChange()
        }

        /** Stops the running observer, so a later [start] begins again. */
        @JvmStatic
        fun stop() = synchronized(this) {
            instance?.end()
            instance = null
        }
    }
}
