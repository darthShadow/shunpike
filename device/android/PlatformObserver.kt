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
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.NetworkInterface

/**
 * Watches the OS's network, Data Saver and battery saver and pushes the state to [sink] as one JSON object, the
 * platform state of the device core: `low_power`, `foreground`, `route_epoch`, `network_cost`, `interfaces`
 * and `default_route_interface`.
 *
 * The state is process-wide, so there is one observer per process: [start] returns the running one. The first
 * caller's sink stays. The engine cannot read the interface list on Android (the OS denies it to apps), so each
 * push carries the full snapshot of the networks with internet access, VPNs included, and `route_epoch` rises
 * exactly when that snapshot changes.
 *
 * `network_cost` is `metered` when the default network is metered or Data Saver restricts the app, `unmetered`
 * otherwise, and `unknown` until the system reports the default network's capabilities and after [stop]. It can
 * change while `route_epoch` stays. [bindSocket] binds a socket to the default network only while that cost is
 * `unmetered`.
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
    private var capabilities: NetworkCapabilities? = null // the default network's; null until the system reports them
    private var dataSaver = false
    private var lastCost = ""
    private var stopped = false

    // Android 8.0 and later follow each onAvailable with the network's capabilities and link properties. Earlier
    // versions send each only when it next changes, so there onAvailable reads them itself. Android warns that such a
    // read inside a callback can be stale or null. It stays right here: the read names its network, so it cannot answer
    // for another one; a later change has its own callback, delivered after this one; and null means the network is
    // gone, which a callback reports too.
    private val readsOnAvailable = Build.VERSION.SDK_INT < 26

    // The two callbacks are internal so that a test can deliver the system's events to them.
    internal val allNetworks = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (!readsOnAvailable) return
            connectivity.getLinkProperties(network)?.let { onLinkPropertiesChanged(network, it) }
        }

        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
            synchronized(lock) { networks[network] = properties }
            changed(false)
        }

        override fun onLost(network: Network) {
            synchronized(lock) { networks.remove(network) }
            changed(false)
        }
    }

    internal val defaultCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            // Until this network's capabilities are known, its cost is unknown.
            val known = if (readsOnAvailable) connectivity.getNetworkCapabilities(network) else null
            val properties = if (readsOnAvailable) connectivity.getLinkProperties(network) else null
            synchronized(lock) {
                defaultNetwork = network
                capabilities = known
                // Before Android 8.0 the name is read here, so that the one of the network left behind does not stay.
                // Later versions report this network's link properties next, and the old name stays until then.
                if (readsOnAvailable) defaultName = properties?.interfaceName.orEmpty()
            }
            changed(false)
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            synchronized(lock) {
                if (network != defaultNetwork) return
                capabilities = networkCapabilities
            }
            changed(false)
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
                    capabilities = null
                }
            }
            changed(false)
        }
    }

    private val powerReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val now = power.isPowerSaveMode
            synchronized(lock) {
                if (stopped || now == lowPower) return
                lowPower = now
                push()
            }
        }
    }

    private val dataSaverReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val now = dataSaverRestricts()
            synchronized(lock) { dataSaver = now }
            changed(false)
        }
    }

    // A synchronous system call, which a NetworkCallback must not make, so the answer is kept in dataSaver.
    private fun dataSaverRestricts() =
        connectivity.restrictBackgroundStatus == ConnectivityManager.RESTRICT_BACKGROUND_STATUS_ENABLED

    private fun register(receiver: BroadcastReceiver, action: String) {
        val filter = IntentFilter(action)
        if (Build.VERSION.SDK_INT >= 33) {
            context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            context.registerReceiver(receiver, filter)
        }
    }

    private fun begin() {
        if (hasBatterySaver) {
            lowPower = power.isPowerSaveMode
            register(powerReceiver, PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
        }
        register(dataSaverReceiver, ConnectivityManager.ACTION_RESTRICT_BACKGROUND_CHANGED)
        seed()
        // A VPN can be the default network, so the list takes VPNs too. A new request asks for NOT_VPN unless that
        // is removed.
        connectivity.registerNetworkCallback(
            NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build(),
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
                capabilities = connectivity.getNetworkCapabilities(active)
            }
            dataSaver = dataSaverRestricts()
        }
    }

    private fun end() {
        runCatching { connectivity.unregisterNetworkCallback(allNetworks) }
        runCatching { connectivity.unregisterNetworkCallback(defaultCallback) }
        runCatching { context.unregisterReceiver(dataSaverReceiver) }
        if (hasBatterySaver) runCatching { context.unregisterReceiver(powerReceiver) }
        synchronized(lock) {
            // A stopped observer cannot see the network change, so nothing may go on counting on the last cost.
            stopped = true
            push()
        }
    }

    /**
     * Raises the epoch and pushes though the interface snapshot did not change. For a change the OS does not announce
     * as a network change but the engine must read again, such as the user granting the local network permission.
     */
    fun reportNetworkChange() = changed(force = true)

    /**
     * Raises the epoch when the interface snapshot changed, or always when [force] is set, and pushes then or when
     * the network cost or the default network changed.
     */
    private fun changed(force: Boolean) {
        synchronized(lock) {
            if (stopped) return
            val snapshot = snapshotJson()
            val moved = force || snapshot != lastSnapshot
            // The network that bindSocket uses can change while the state stays: a new network on the same interface.
            if (!moved && cost() == lastCost && defaultNetwork == published.network) return
            lastSnapshot = snapshot
            if (moved) epoch++
            push()
        }
    }

    // Publishes the cost and network for bindSocket and hands the state to the sink, under the lock that orders the
    // changes, so the sink never sees an older epoch after a newer one. The publish comes first and bindSocket takes no
    // lock, so a socket bound during the sink call is judged by this change. A later change waits for that call to
    // return, so the sink must not block. The caller holds lock.
    private fun push() {
        lastCost = cost()
        published = Published(lastCost, defaultNetwork)
        sink(stateJson())
    }

    // The caller holds lock.
    private fun cost(): String {
        val current = capabilities
        return when {
            stopped || current == null -> "unknown"
            dataSaver || !current.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) -> "metered"
            else -> "unmetered"
        }
    }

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
        .put("route_epoch", epoch)
        .put("network_cost", cost())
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

    // The latest push's cost and the network it describes, in one value, so a reader never pairs the cost of one push
    // with the network of another.
    private data class Published(val cost: String, val network: Network?)

    companion object {
        private const val DEFAULT_MTU = 1500
        private var instance: PlatformObserver? = null

        // Written under the running observer's lock and read without it. The cost is unknown before the first push
        // and after stop.
        @Volatile
        private var published = Published("unknown", null)

        /** Binds socket [fd] to the default network while it is unmetered. Throws IOException otherwise. */
        @JvmStatic
        @Throws(IOException::class)
        fun bindSocket(fd: Int) {
            val now = published
            val network = now.network
            if (now.cost != "unmetered" || network == null) throw IOException("no unmetered default network")
            // fromFd duplicates fd: the duplicate is closed here, and fd stays the caller's.
            ParcelFileDescriptor.fromFd(fd).use { network.bindSocket(it.fileDescriptor) }
        }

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
