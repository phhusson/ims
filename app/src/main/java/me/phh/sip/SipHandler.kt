//SPDX-License-Identifier: GPL-2.0
package me.phh.sip

import android.annotation.SuppressLint
import android.content.Context
import android.media.*
import android.net.*
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import android.telephony.CellInfoGsm
import android.telephony.CellInfoLte
import android.telephony.CellInfoNr
import android.telephony.CellInfoWcdma
import android.telephony.PhoneNumberUtils
import android.telephony.Rlog
import android.telephony.SmsManager
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import android.telephony.imsmedia.*
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import me.phh.ims.Rnnoise
import java.io.*
import java.net.*
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.thread
import kotlin.concurrent.withLock
import kotlin.random.Random

private data class smsHeaders(
    val dest: String,
    val callId: String,
    val cseq: String,
)

class SipHandler(val ctxt: Context) {
    companion object {
        private const val TAG = "PHH SipHandler"
    }

    val myHandler = Handler(HandlerThread("PhhMmTelFeature").apply { start() }.looper)
    val myExecutor = Executor { p0 -> myHandler.post(p0) }
    val imsMediaManager = ImsMediaManager(ctxt, myExecutor, object:
        ImsMediaManager.OnConnectedCallback {
        override fun onConnected() {
            Rlog.d(TAG, "ImsMediaManager connected")
        }

        override fun onDisconnected() {
            Rlog.d(TAG, "ImsMediaManager disconnected")
        }
    })

    private val subscriptionManager: SubscriptionManager
    private val telephonyManager: TelephonyManager
    private val connectivityManager: ConnectivityManager
    private val ipSecManager: IpSecManager
    init {
        subscriptionManager = ctxt.getSystemService(SubscriptionManager::class.java)
        telephonyManager = ctxt.getSystemService(TelephonyManager::class.java)
        connectivityManager = ctxt.getSystemService(ConnectivityManager::class.java)
        ipSecManager = ctxt.getSystemService(IpSecManager::class.java)
    }

    @SuppressLint("MissingPermission")
    private val activeSubscription = subscriptionManager.activeSubscriptionInfoList[0]
    private val imei = telephonyManager.getDeviceId(activeSubscription.simSlotIndex)
    private val subId = activeSubscription.subscriptionId
    private val mcc = telephonyManager.simOperator.substring(0 until 3)
    private var mnc =
        telephonyManager.simOperator.substring(3).let { if (it.length == 2) "0$it" else it }
    private val imsi = telephonyManager.subscriberId

    /* Carrier specific settings
     */
    val isControlSocketUdp = when(mcc + mnc) {
        "450006" -> true // LG U+ can only do UDP
        "208010" -> true // 20810 can do TCP and UDP. use this for testing
        else -> false
    }
    val forceSmsc = when(mcc + mnc) {
        "450006" -> "821080010585" // LG U+
        else -> null
    }
    // Sess is more secure so default to it
    val requireNonsessAka = when(mcc + mnc) {
        "450006" -> true
        else -> false
    }

    //private val realm = "ims.mnc$mnc.mcc$mcc.3gppnetwork.org"
    private val realm = "ims.mnc$mnc.mcc$mcc.3gppnetwork.org"
    private val user = "$imsi@$realm"
    private var akaDigest =
        """Digest username="$user",realm="$realm",nonce="",uri="sip:$realm",response="",algorithm=AKAv1-MD5"""

    fun generateCallId(): SipHeadersMap {
        val callId = randomBytes(12).toHex()
        return mapOf("call-id" to listOf(callId))
    }
    private var registerCounter = 1
    private var registerHeaders =
        """
        From: <sip:$user>
        To: <sip:$user>
        """.toSipHeadersMap() + generateCallId()
    private var commonHeaders = "".toSipHeadersMap()
    private var contact = ""
    private var mySip = ""
    private var myTel = ""

    // too many lateinit, bad separation?
    lateinit private var localAddr: InetAddress
    lateinit private var pcscfAddr: InetAddress

    data class SipIpsecSettings(
        val clientSpiC: IpSecManager.SecurityParameterIndex,
        val clientSpiS: IpSecManager.SecurityParameterIndex,
        val serverSpiC: IpSecManager.SecurityParameterIndex? = null,
        val serverSpiS: IpSecManager.SecurityParameterIndex? = null,
    )
    lateinit var ipsecSettings: SipIpsecSettings

    lateinit private var network: Network

    lateinit private var plainSocket: SipConnection
    lateinit private var socket: SipConnection
    lateinit private var serverSocket: SipConnectionTcpServer
    lateinit private var serverSocketUdp: SipConnectionUdpServer
    private var reliableSequenceCounter = 67

    private val cbLock = ReentrantLock()
    private var requestCallbacks: Map<SipMethod, ((SipRequest) -> Int)> = mapOf()
    private var responseCallbacks: Map<String, ((SipResponse) -> Boolean)> = mapOf()
    private var imsReady = false
    var imsReadyCallback: (() -> Unit)? = null
    var imsFailureCallback: (() -> Unit)? = null
    var onSmsReceived: ((Int, String, ByteArray) -> Unit)? = null
    var onSmsStatusReportReceived: ((Int, String, ByteArray) -> Unit)? = null
    var onIncomingCall: ((handle: Object, from: String, extras: Map<String, String>) -> Unit)? =
        null
    var onCancelledCall: ((callId: String, local: Boolean, status: Int?, message: String?) -> Unit)? = null
    private val smsLock = ReentrantLock()
    private var smsToken = 0
    private val smsHeadersMap = mutableMapOf<Int, smsHeaders>()

    fun setRequestCallback(method: SipMethod, cb: (SipRequest) -> Int) {
        cbLock.withLock { requestCallbacks += (method to cb) }
    }
    fun setResponseCallback(callId: String, cb: (SipResponse) -> Boolean) {
        cbLock.withLock { responseCallbacks += (callId to cb) }
    }

    fun parseMessage(reader: SipReader, writer: OutputStream): Boolean {
        val msg =
            try {
                reader.parseMessage()
            } catch (e: SocketException) {
                Rlog.d(TAG, "Got exception $e")
                if ("$e" == "java.net.SocketException: Try again") {
                    // we sometimes seem to get EAGAIN
                    return true
                }
                throw e
            }
        Rlog.d(TAG, "RObject() message $msg")
        if (msg is SipResponse) {
            return handleResponse(msg)
        }
        if (msg !is SipRequest) {
            // invalid message, stop trying
            Rlog.d(TAG, "Got invalid message! Closing socket (except main)")
            return false
        }

        val requestCb = cbLock.withLock { requestCallbacks[msg.method] }
        val status = when (msg.method) {
            SipMethod.INVITE -> handleCall(msg, writer)
            SipMethod.PRACK -> handlePrack(msg, writer)
            SipMethod.CANCEL -> handleCancel(msg, writer)
            SipMethod.ACK -> handleAck(msg)
            SipMethod.BYE -> handleBye(msg, writer)
            SipMethod.UPDATE -> handleUpdate(msg, writer)
            else -> requestCb?.invoke(msg) ?: 200
        }
        if(status == 0) return true
        val reply =
            SipResponse(
                statusCode = status,
                statusString = if (status == 200) "OK" else if (status == 100) "Trying" else "ERROR",
                headersParam =
                    msg.headers.filter { (k, _) ->
                        k in listOf("cseq", "via", "from", "to", "call-id")
                    }
            )
        Rlog.d(TAG, "Replying back with $reply")
        synchronized(writer) { writer.write(reply.toByteArray()) }

        return true
    }

    fun handleResponse(response: SipResponse): Boolean {
        val callId = response.headers["call-id"]?.get(0)
        if (callId == null) {
            // message without call-id should never happen, close connection
            return false
        }
        val method = response.headers["cseq"]?.firstOrNull()?.trim()?.takeLastWhile { !it.isWhitespace() }
        if (method == "CANCEL" || method == "BYE") {
            terminationTransactions.response(response)
            return true
        }
        val responseCb = cbLock.withLock { responseCallbacks[callId] }
        if (responseCb == null) {
            // nothing to do
            return true
        }

        if (responseCb(response)) {
            // remove callback if done
            cbLock.withLock { responseCallbacks -= callId }
        }
        return true
    }

    var abandonnedBecauseOfNoPcscf = false
    fun connect() {
        abandonnedBecauseOfNoPcscf = false
        Rlog.d(TAG, "Trying to connect to SIP server")
        val lp = connectivityManager.getLinkProperties(network)
        Rlog.d(TAG, "Got link properties $lp")
        val pcscfs = (lp!!.javaClass.getMethod("getPcscfServers").invoke(lp) as List<*>).sortedBy { if(it is Inet6Address) 0 else 1 }
        val pcscf = if (pcscfs.isNotEmpty()) {
            pcscfs[0] as InetAddress
        } else {
            Rlog.w(TAG, "Had no Pcscf Sever defined, aborting")
            val t = try { InetAddress.getByName("ims.mnc${mnc}.mcc${mcc}.pub.3gppnetwork.org") } catch(t: Throwable) { null }
            val t2 = try { InetAddress.getByName("ims.mnc${mnc}.mcc${mcc}.3gppnetwork.org") } catch(t: Throwable) { null }
            Rlog.d(TAG, "Resolved $t and $t2")
            //imsFailureCallback?.invoke()
            //abandonnedBecauseOfNoPcscf = true
            //return
            // For annoying broken Vince's RIL that can't report Pcscf
            InetAddress.getByName("2001:4c48:400:100::2") //,/2001:4c48:400::3:2
        }

        localAddr = lp.linkAddresses.map { it.address }.sortedBy { if(it is Inet6Address) 0 else 1 }.first()
        pcscfAddr = pcscf

        Rlog.w(TAG, "Connecting with address $localAddr to $pcscfAddr")

        val clientSpiC = ipSecManager.allocateSecurityParameterIndex(localAddr)
        val clientSpiS = ipSecManager.allocateSecurityParameterIndex(localAddr, clientSpiC.spi + 1)
        ipsecSettings = SipIpsecSettings(
            clientSpiS = clientSpiS,
            clientSpiC = clientSpiC)

        plainSocket = if (isControlSocketUdp)
            SipConnectionUdp(network, pcscfAddr, localAddr)
        else
            SipConnectionTcp(network, pcscfAddr, localAddr)
        plainSocket.connect(5060)
        socket = if(plainSocket is SipConnectionTcp)
                SipConnectionTcp(network, pcscfAddr, plainSocket.gLocalAddr())
            else
                SipConnectionUdp(network, pcscfAddr, plainSocket.gLocalAddr())
        serverSocket =
            SipConnectionTcpServer(network, pcscfAddr, plainSocket.gLocalAddr(), socket.gLocalPort() + 1)
        serverSocketUdp =
            SipConnectionUdpServer(network, pcscfAddr, plainSocket.gLocalAddr(), socket.gLocalPort() + 1)

        Rlog.d(TAG, "Src port is ${socket.gLocalPort()}, TCP server port is ${serverSocket.localPort}, UDP server port is ${serverSocketUdp.localPort}")
        updateCommonHeaders(plainSocket)
        register(plainSocket.gWriter())
        val plainRegReply =
            if (plainSocket is SipConnectionTcp) {
                plainSocket.gReader().parseMessage()
            } else {
                // In some IMS servers, in UDP send mode, message might come back to plainSocket or to serverSocketUdp
                if (select(listOf(serverSocketUdp.getChannel(), plainSocket.getChannel())) == 0)
                    serverSocketUdp.gReader().parseMessage()
                else
                    plainSocket.gReader().parseMessage()

            }
        Rlog.d(TAG, "Received $plainRegReply")
        plainSocket.close()
        if (plainRegReply !is SipResponse || plainRegReply.statusCode != 401) {
            Rlog.w(TAG, "Didn't get expected response from initial register, aborting")
            imsFailureCallback?.invoke()
            return
        }

        val (wwwAuthenticateType, wwwAuthenticateParams) =
            plainRegReply.headers["www-authenticate"]!![0].getAuthValues()
        require(wwwAuthenticateType == "Digest")
        val nonceB64 = wwwAuthenticateParams["nonce"]!!

        Rlog.d(TAG, "Requesting AKA challenge")
        val akaResult = sipAkaChallenge(telephonyManager, nonceB64)
        akaDigest =
            if(requireNonsessAka)
                SipAkaDigest(
                    user = user,
                    realm = realm,
                    uri = "sip:$realm",
                    nonceB64 = nonceB64,
                    opaque = wwwAuthenticateParams["opaque"],
                    akaResult = akaResult
                )
                .toString()
            else
            SipAkaDigestSess(
                    user = user,
                    realm = realm,
                    uri = "sip:$realm",
                    nonceB64 = nonceB64,
                    opaque = wwwAuthenticateParams["opaque"],
                    akaResult = akaResult
                )
                .toString()

        var portS = 5060
        // Check if there is a security-server header in the reply
        if(plainRegReply.headers.containsKey("security-server")) {
            val securityServer = plainRegReply.headers["security-server"]!!
            commonHeaders += ("security-verify" to securityServer)
            registerHeaders += ("security-verify" to securityServer)
            val supported_alg = listOf("hmac-sha-1-96", "hmac-md5-96")
            val supported_ealg = listOf("aes-cbc", "null")
            val (securityServerType, securityServerParams) =
                securityServer
                    .map { it.getParams() }
                    .filter {
                        val thisEAlg = it.component2()["ealg"] ?: "null"
                        supported_ealg.contains(thisEAlg)
                    }
                    .filter { supported_alg.contains(it.component2()["alg"]) }
                    .sortedByDescending { it.component2()["q"]?.toFloat() ?: 0.toFloat() }[0]
            require(securityServerType == "ipsec-3gpp")

            portS = securityServerParams["port-s"]!!.toInt()
            // spi string is 32 bit unsigned, but ipSecManager wants an int...
            val spiS = securityServerParams["spi-s"]!!.toUInt().toInt()
            val serverSpiS = ipSecManager.allocateSecurityParameterIndex(pcscfAddr, spiS)

            val spiC = securityServerParams["spi-c"]!!.toUInt().toInt()
            val serverSpiC = ipSecManager.allocateSecurityParameterIndex(pcscfAddr, spiC)

            ipsecSettings = SipIpsecSettings(
                clientSpiS = clientSpiS,
                clientSpiC = clientSpiC,
                serverSpiC = serverSpiC,
                serverSpiS = serverSpiS)

            val ealg = securityServerParams["ealg"] ?: "null"
            val (alg, hmac_key) = if (securityServerParams["alg"] == "hmac-sha-1-96") {
                // sha-1-96 mac key must be 160 bits, pad ik
                IpSecAlgorithm.AUTH_HMAC_SHA1 to akaResult.ik + ByteArray(4)
            } else {
                IpSecAlgorithm.AUTH_HMAC_MD5 to akaResult.ik
            }
            val ipSecBuilder =
                IpSecTransform.Builder(ctxt)
                    .setAuthentication(IpSecAlgorithm(alg, hmac_key, 96))
                    .also {
                        if (ealg == "aes-cbc") {
                            it.setEncryption(IpSecAlgorithm(IpSecAlgorithm.CRYPT_AES_CBC, akaResult.ck))
                        }
                    }

            val serverInTransform = ipSecBuilder.buildTransportModeTransform(pcscfAddr, clientSpiS)
            val serverOutTransform = ipSecBuilder.buildTransportModeTransform(localAddr, serverSpiC)
            socket.enableIpsec(ipSecBuilder, ipSecManager, clientSpiC, serverSpiS)
            serverSocket.enableIpsec(ipSecManager, serverInTransform, serverOutTransform)
            serverSocketUdp.enableIpsec(ipSecManager, serverInTransform, serverOutTransform)
        }
        socket.connect(portS)
        updateCommonHeaders(socket)
        register()
        val regReply = (
            if (socket is SipConnectionTcp) socket.gReader()
            else if (socket is SipConnectionUdp) serverSocketUdp.gReader()
            else socket.gReader()
        ).parseMessage()!!
        Rlog.d(TAG, "Received $regReply")

        if (regReply !is SipResponse || regReply.statusCode != 200) {
            Rlog.w(TAG, "Could not connect, aborting SIP")
            imsFailureCallback?.invoke()
            return
        }

        setResponseCallback(registerHeaders["call-id"]!![0], ::registerCallback)
        setRequestCallback(SipMethod.MESSAGE, ::handleSms)
        handleResponse(regReply)

        // two ways we'll get incoming messages:
        // - reply to normal socket (just read forever)
        // - connection to server socket
        // start both in threads as we're only called here from network
        // callback from which it's better to return
        CoroutineScope(Dispatchers.IO).launch {
            // XXX catch and reconnect on 'java.net.SocketException: Software caused connection
            // abort' ?
            try {
                while (true) {
                    parseMessage(socket.gReader(), socket.gWriter())
                }
            } catch(t: Throwable) {
                Rlog.d(TAG, "Got exception in main/control socket", t)
            }
            socket.close()
        }
        CoroutineScope(Dispatchers.IO).launch {
            try {
                while (true) {
                    // XXX catch and reconnect on 'java.net.SocketException: Socket closed' ?
                    val client = serverSocket.serverSocket.accept()
                    // there can only be a single client at a time because
                    // both source and destination ports are fixed
                    val reader = client.getInputStream().sipReader()
                    val writer = client.getOutputStream()
                    while (parseMessage(reader, writer)) { }
                    client.close()
                }
            } catch(t: Throwable) {
                Rlog.d(TAG, "Got exception in TCP server socket", t)
            }
        }
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val bufferIn = ByteArray(128 * 1024)
                val dgramPacketIn = DatagramPacket(bufferIn, bufferIn.size)
                while (true) {
                    dgramPacketIn.length = bufferIn.size
                    serverSocketUdp.socket.receive(dgramPacketIn)
                    Rlog.d(TAG, "Received dgram packet")
                    val baIs = ByteArrayInputStream(dgramPacketIn.data, dgramPacketIn.offset, dgramPacketIn.length)
                    val reader = baIs.sipReader()
                    val peer = dgramPacketIn.socketAddress
                    val writer = object : OutputStream() {
                        override fun write(value: Int) = write(byteArrayOf(value.toByte()))

                        override fun write(bytes: ByteArray) {
                            serverSocketUdp.socket.send(DatagramPacket(bytes, bytes.size, peer))
                        }
                    }
                    while (parseMessage(reader, writer)) { }
                }
            } catch(t: Throwable) {
                Rlog.d(TAG, "Got exception in UDP server socket", t)
            }
        }
    }

    fun getVolteNetwork() {
        // TODO add something similar for VoWifi ipsec tunnel?
        Rlog.d(TAG, "Requesting IMS network")
        connectivityManager.requestNetwork(NetworkRequest.Builder()
            //.addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
            //.addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            //.setNetworkSpecifier(subId.toString())
            .addCapability(NetworkCapabilities.NET_CAPABILITY_IMS)
            //.addCapability(NetworkCapabilities.NET_CAPABILITY_MMTEL)
            .build(),
            object : ConnectivityManager.NetworkCallback() {
                override fun onUnavailable() {
                    Rlog.d(TAG, "IMS network unavailable")
                }

                override fun onLost(network: Network) {
                    Rlog.d(TAG, "IMS network lost")
                }

                override fun onBlockedStatusChanged(network: Network, blocked: Boolean) {
                    Rlog.d(TAG, "IMS network blocked status changed $blocked")
                }

                override fun onCapabilitiesChanged(
                    network: Network,
                    networkCapabilities: NetworkCapabilities
                ) {
                    Rlog.d(TAG, "IMS network capabilities changed $networkCapabilities")
                }

                override fun onLosing(network: Network, maxMsToLive: Int) {
                    Rlog.d(TAG, "IMS network losing")
                }

                override fun onLinkPropertiesChanged(
                    _network: Network,
                    linkProperties: LinkProperties
                ) {
                    Rlog.d(TAG, "IMS network link properties changed $linkProperties")
                    val pcscfs = linkProperties!!.javaClass.getMethod("getPcscfServers").invoke(linkProperties) as List<*>
                    Rlog.d(TAG, "Got pcscfs $pcscfs")
                    if(pcscfs.isNotEmpty() && abandonnedBecauseOfNoPcscf) {
                        connect()
                    }
                }

                override fun onAvailable(_network: Network) {
                    Rlog.d(TAG, "Got IMS network.")
                    if (!this@SipHandler::network.isInitialized) {
                        network = _network
                        thread {
                            Thread.sleep(4000)
                            connect()
                        }
                    } else {
                        Rlog.d(TAG, "... don't try anything")
                    }
                }
            }
        )
    }

    fun updateCommonHeaders(socket: SipConnection) {
        // Note: we are giving serverSocket (TCP) port, but TCP and UDP servers use the same port
        val local = if(socket.gLocalAddr() is Inet6Address)
            "[${socket.gLocalAddr().hostAddress}]:${serverSocket.localPort}"
        else
            "${socket.gLocalAddr().hostAddress}:${serverSocket.localPort}"

        val sipInstance = "<urn:gsma:imei:${imei.substring(0,8)}-${imei.substring(8,14)}-0>"
        val transport = if (socket is SipConnectionTcp) "tcp" else "udp"
        contact =
            """<sip:$imsi@$local;transport=$transport>;expires=600000;+sip.instance="$sipInstance";+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";+g.3gpp.smsip;audio"""
        val newHeaders =
            (if(socket is SipConnectionTcp) {
                """
                Via: SIP/2.0/TCP $local;rport
                """
            } else {
                """
                Via: SIP/2.0/UDP $local;rport
                """
            }).toSipHeadersMap()
        registerHeaders += newHeaders
        commonHeaders += newHeaders
    }

    @SuppressLint("MissingPermission")
    fun register(_writer: OutputStream? = null) {
        val tm = ctxt.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager

        val cellInfoList = tm.getAllCellInfo()
        for(cell in cellInfoList) {
            if(cell is CellInfoLte) {
                val cellIdentity = cell.cellIdentity
                val cellSignalStrength = cell.cellSignalStrength
                Rlog.d(TAG, "LTE cell: ${cellIdentity.ci}, ${cellIdentity.pci}, ${cellIdentity.tac}, ${cellIdentity.mcc}, ${cellIdentity.mnc}, ${cellSignalStrength.dbm}")
            } else if(cell is CellInfoNr) {
                val cellIdentity = cell.cellIdentity
                val cellSignalStrength = cell.cellSignalStrength
                Rlog.d(TAG, "NR cell: ${cellIdentity.operatorAlphaLong}, ${cellIdentity.operatorAlphaShort}, ${cellIdentity}")
            } else if(cell is CellInfoWcdma) {
                val cellIdentity = cell.cellIdentity
                val cellSignalStrength = cell.cellSignalStrength
                Rlog.d(TAG, "WCDMA cell: ${cellIdentity.cid}, ${cellIdentity.lac}, ${cellIdentity.mcc}, ${cellIdentity.mnc}, ${cellSignalStrength.dbm}")
            } else if(cell is CellInfoGsm) {
                val cellIdentity = cell.cellIdentity
                val cellSignalStrength = cell.cellSignalStrength
                Rlog.d(TAG, "GSM cell: ${cellIdentity.cid}, ${cellIdentity.lac}, ${cellIdentity.mcc}, ${cellIdentity.mnc}, ${cellSignalStrength.dbm}")
            }
        }

        // XXX samsung rom apparently regenerates local SPIC/SPIS every register,
        // this doesn't affect current connections but possibly affects new incoming
        // connections ? Just keep it constant for now
        // XXX samsung doesn't increment cnonce but it would be better to avoid replays?
        // well that'd only matter if the server refused replays, so keep as is.
        // XXX timeout/retry? notification on fail? receive on thread?

        val writer = _writer ?: socket.gWriter()

        fun secClient(alg: String, ealg: String) =
            "ipsec-3gpp;prot=esp;mod=trans;spi-c=${ipsecSettings.clientSpiC.spi};spi-s=${ipsecSettings.clientSpiS.spi};port-c=${socket.gLocalPort()};port-s=${serverSocket.localPort};ealg=${ealg};alg=${alg}"

        val algs = listOf("hmac-sha-1-96", "hmac-md5-96")
        val ealgs = listOf("null", "aes-cbc")
        val secClients = algs.flatMap { alg -> ealgs.map { ealg -> secClient(alg, ealg) }}
        val secClientLine =
            "Security-Client: ${secClients.joinToString(", ")}"

                    //P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=216302ee2003a107
        val msg =
            SipRequest(
                SipMethod.REGISTER,
                "sip:$realm",
                //"sip:lte-lguplus.co.kr",
                registerHeaders +
                    """
                    Expires: 600000
                    Cseq: $registerCounter REGISTER
                    Contact: $contact
                    Supported: path, gruu, sec-agree
                    Allow: INVITE, ACK, CANCEL, BYE, UPDATE, REFER, NOTIFY, MESSAGE, PRACK, OPTIONS
                    Authorization: $akaDigest
                    Require: sec-agree
                    Proxy-Require: sec-agree
                    $secClientLine
                    """.toSipHeadersMap()
            ) // route present on all calls except this
        Rlog.d(TAG, "Sending $msg")
        synchronized(writer) { writer.write(msg.toByteArray()) }
        registerCounter += 1
    }

    fun registerCallback(response: SipResponse): Boolean {
        // once we get there all register must be successful
        // on failure just abort thread, ims will restart
        require(response.statusCode == 200)

        val r =  Regex("lr;[^>]*")
        val route =
            (response.headers.getOrDefault("service-route", emptyList()) +
                    response.headers.getOrDefault("path", emptyList()))
                .toSet() // remove duplicates
                .toList()
                .map {
                    r.replace(it, "lr")
                }

        val associatedUri =
            response.headers["p-associated-uri"]!!
                .flatMap { it.split(",") }
                .map { it.trimStart('<').trimEnd('>').split(':') }
        val preSip = associatedUri.first { it[0] == "sip" }[1]

        mySip = "sip:" + preSip
        myTel = associatedUri.firstOrNull { it[0] == "tel" }?.get(1) ?: preSip.split("@")[0]
        commonHeaders +=
            mapOf(
                "route" to route,
                "from" to listOf("<$mySip>"),
                "to" to listOf("<$mySip>"),
            )

        subscribe()
        // always keep callback
        return false
    }

    fun subscribe() {
        val local =
            if(socket.gLocalAddr() is Inet6Address)
                "[${socket.gLocalAddr().hostAddress}]:${serverSocket.localPort}"
            else
                "${socket.gLocalAddr().hostAddress}:${serverSocket.localPort}"
        val sipInstance = "<urn:gsma:imei:${imei.substring(0,8)}-${imei.substring(8,14)}-0>"
        val transport = if (socket is SipConnectionTcp) "tcp" else "udp"
        val contactTel =
            """<sip:$myTel@$local;transport=$transport>;expires=600000;+sip.instance="$sipInstance";+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";+g.3gpp.smsip;audio"""
        val msg =
            SipRequest(
                SipMethod.SUBSCRIBE,
                "$mySip",
                commonHeaders +
                    """
                    Contact: $contactTel
                    P-Preferred-Identity: <$mySip>
                    Event: reg
                    Expires: 600000
                    Supported: sec-agree
                    Require: sec-agree
                    Proxy-Require: sec-agree
                    Allow: INVITE, ACK, CANCEL, BYE, UPDATE, REFER, NOTIFY, INFO, MESSAGE, PRACK, OPTIONS
                    Accept: application/reginfo+xml
                    P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=20810b8c49752501
                    """.toSipHeadersMap()
            )
        if (!imsReady) {
            setResponseCallback(msg.headers["call-id"]!![0], ::subscribeCallback)
        }
        Rlog.d(TAG, "Sending $msg")
        synchronized(socket.gWriter()) { socket.gWriter().write(msg.toByteArray()) }
    }

    fun subscribeCallback(response: SipResponse): Boolean {
        /*if (response.statusCode != 200) {
            imsFailureCallback?.invoke()
            return true
        }*/
        imsReadyCallback?.invoke()
        imsReady = true
        return true
    }

    private fun SipRequest.responseHeaders() =
        headers.filterKeys { it in listOf("cseq", "via", "from", "to", "call-id") }

    private fun SipMessage.hasSdp(): Boolean =
        headers["content-type"]?.firstOrNull()?.substringBefore(';')?.trim().equals("application/sdp", ignoreCase = true)

    private fun SipMessage.hasOption(header: String, option: String): Boolean =
        headers[header].orEmpty().any { value ->
            value.split(',').any { it.trim().equals(option, ignoreCase = true) }
        }

    private fun SipRequest.matchesDialog(call: Call): Boolean =
        headers["call-id"] == call.callHeaders["call-id"] &&
            headers.dialogTag("to") == call.callHeaders.dialogTag("to") &&
            headers.dialogTag("from") == call.callHeaders.dialogTag("from")

    private fun sendCallResponse(reply: SipResponse, writer: OutputStream = socket.gWriter()) {
        Rlog.d(TAG, "Sending $reply")
        synchronized(writer) { writer.write(reply.toByteArray()) }
    }

    private fun sendCallRequest(request: SipRequest, writer: OutputStream = socket.gWriter()) {
        Rlog.d(TAG, "Sending $request")
        synchronized(writer) { writer.write(request.toByteArray()) }
    }

    private val terminationTimerHandler by lazy {
        Handler(HandlerThread("SipTerminationTimers").apply { start() }.looper)
    }
    private val terminationTransactions = SipTerminationTransactions(
        now = SystemClock::uptimeMillis,
        schedule = { task, delay -> terminationTimerHandler.postDelayed(task, delay) },
        cancel = { task -> terminationTimerHandler.removeCallbacks(task) },
        log = { message, error ->
            if (error == null) Rlog.d(TAG, message) else Rlog.w(TAG, message, error)
        },
    )

    private fun sendTerminationRequest(
        request: SipRequest,
        connection: SipConnection = socket,
        dialog: SipDialogId? = null,
        onComplete: () -> Unit = {},
    ) {
        val bytes = request.toByteArray()
        terminationTransactions.send(request, connection is SipConnectionUdp, dialog, transmit = { retry ->
            val writer = connection.gWriter()
            if (retry == 0) Rlog.d(TAG, "Sending $request")
            synchronized(writer) { writer.write(bytes) }
        }, onComplete = onComplete)
    }

    private val closingDialogs = mutableMapOf<SipDialogId, Any>()

    private fun rememberClosedDialog(id: SipDialogId, refresh: Boolean = false): Boolean {
        if (!refresh && id in closingDialogs) return false
        val marker = Any()
        closingDialogs[id] = marker
        myHandler.postDelayed({
            synchronized(this) { closingDialogs.remove(id, marker) }
        }, SIP_TRANSACTION_TIMEOUT)
        return true
    }

    private fun sendBye(dialog: SipDialog, cseq: Int, onComplete: () -> Unit = {}) {
        if (!rememberClosedDialog(dialog.id)) return
        val headers = if ("security-verify" in commonHeaders) {
            commonHeaders + mapOf("require" to listOf("sec-agree"), "proxy-require" to listOf("sec-agree"))
        } else commonHeaders
        sendTerminationRequest(dialog.request(SipMethod.BYE, cseq, headers),
            dialog = dialog.id, onComplete = onComplete)
    }

    private fun sendIncomingHangupBye(incoming: IncomingInvite) {
        sendBye(incoming.dialog, 1) { notifyCallEnded(incoming.dialog.id.callId, local = true) }
    }

    private fun retransmitUntilAcknowledged(
        call: Call, incoming: IncomingInvite, response: SipResponse, delay: Long = 500L, elapsed: Long = 0L,
    ) {
        myHandler.postDelayed({
            synchronized(this@SipHandler) {
                if (incomingInvite !== incoming || incoming.inviteResponse !== response || callStopped.get() ||
                    incoming.pendingRseq == null
                ) return@synchronized

                if (elapsed + delay >= SIP_TRANSACTION_TIMEOUT) {
                    sendIncomingFinal(call, incoming, SipResponse(504, "Server Time-out", call.callHeaders))
                    stopCall(call)
                    return@synchronized
                }
                sendCallResponse(response, incoming.responseWriter)
                retransmitUntilAcknowledged(call, incoming, response, delay * 2, elapsed + delay)
            }
        }, delay.coerceAtMost(SIP_TRANSACTION_TIMEOUT - elapsed))
    }

    private val incomingFinals = mutableMapOf<String, IncomingInvite>()

    private fun sendIncomingFinal(call: Call, incoming: IncomingInvite, response: SipResponse) {
        val callId = incoming.dialog.id.callId
        val accepted = response.statusCode in 200..299
        val retry = accepted || socket is SipConnectionUdp
        incoming.inviteResponse = response
        incoming.accepted = accepted
        incomingFinals[callId] = incoming
        fun transmit() {
            try {
                sendCallResponse(response, incoming.responseWriter)
            } catch (e: IOException) {
                Rlog.w(TAG, "Could not send final INVITE response", e)
            }
        }
        fun awaitAck(delay: Long, elapsed: Long) {
            val wait = delay.coerceAtMost(SIP_TRANSACTION_TIMEOUT - elapsed)
            myHandler.postDelayed({
                synchronized(this) {
                    if (incomingFinals[callId] !== incoming) return@synchronized
                    if (elapsed + wait >= SIP_TRANSACTION_TIMEOUT) {
                        incomingFinals.remove(callId)
                        if (accepted && !incoming.finalAcknowledged) {
                            if (incoming.localHangup) sendIncomingHangupBye(incoming)
                            else sendBye(incoming.dialog, 1)
                            if (incomingInvite === incoming && !callStopped.get()) stopCall(call)
                        }
                    } else {
                        if (!incoming.finalAcknowledged) transmit()
                        awaitAck((delay * 2).coerceAtMost(SIP_T2), elapsed + wait)
                    }
                }
            }, wait)
        }
        transmit()
        awaitAck(if (retry) SIP_T1 else SIP_TRANSACTION_TIMEOUT, 0)
    }

    private fun ringIncomingCall(call: Call, incoming: IncomingInvite) {
        if (incoming.ringing) return
        if (incoming.precondition && (incoming.pendingRseq != null || !incoming.peerReady)) return
        val rseq = if (incoming.requires100rel) {
            incoming.pendingRseq ?: reliableSequenceCounter++
        } else null
        incoming.pendingRseq = rseq
        val headers = if (rseq != null) {
            call.callHeaders + mapOf("require" to listOf("100rel"), "rseq" to listOf(rseq.toString()))
        } else call.callHeaders
        val response = SipResponse(180, "Ringing", headers)
        incoming.ringing = true
        incoming.inviteResponse = response
        sendCallResponse(response, incoming.responseWriter)
        if (rseq != null) retransmitUntilAcknowledged(call, incoming, response)
        val callId = call.callHeaders.getValue("call-id").first()
        myHandler.post {
            onIncomingCall?.invoke(Object(), incoming.caller, mapOf("call-id" to callId))
        }
    }

    @Synchronized
    private fun handlePrack(request: SipRequest, writer: OutputStream): Int {
        val rack = request.headers["rack"]?.singleOrNull()?.trim()?.split(Regex("\\s+"))
        if (rack?.size != 3 || rack[0].toIntOrNull() == null) return 400
        val call = currentCall ?: return 481
        val incoming = incomingInvite ?: return 481
        if (call.outgoing || callStopped.get() || !request.matchesDialog(call) ||
            rack.drop(1).joinToString(" ") != call.callHeaders["cseq"]?.firstOrNull()
        ) return 481
        val rseq = rack[0].toInt()
        if (rseq != incoming.pendingRseq && rseq !in incoming.acknowledgedRseqs) return 481

        sendCallResponse(SipResponse(200, "OK", request.responseHeaders()), writer)
        if (rseq == incoming.pendingRseq) {
            incoming.pendingRseq = null
            incoming.acknowledgedRseqs += rseq
            ringIncomingCall(call, incoming)
        }
        return 0
    }

    @Synchronized
    private fun handleUpdate(request: SipRequest, writer: OutputStream): Int {
        val call = currentCall ?: return 481
        if (callStopped.get() || request.headers["call-id"] != call.callHeaders["call-id"]) return 481
        val incoming = if (call.outgoing) null else incomingInvite ?: return 481
        if (incoming != null && !request.matchesDialog(call)) return 481
        if (request.body.isEmpty()) return 200
        incoming?.updateResponse?.let {
            if (it.headers["cseq"] == request.headers["cseq"]) {
                sendCallResponse(it, writer)
                return 0
            }
        }
        if (!request.hasSdp()) return 415
        val offer = request.body.parseAudioSdp() ?: return 488
        if (incoming != null && (!offer.supportsAmr(call.amrTrack) ||
                offer.octetAligned(call.amrTrack) != call.amrOctetAligned ||
                (call.dtmfTrack != null && call.dtmfTrack !in offer.payloadsFor("telephone-event/8000")))
        ) return 488

        val precondition = incoming?.precondition ?: true
        val peerReady = if (incoming?.precondition == true) {
            val peerStatus = offer.attributes.firstOrNull { it.startsWith("curr:qos local ") }
            peerStatus?.let { it == "curr:qos local sendrecv" } ?: incoming.peerReady
        } else true
        val updated = call.copy(
            rtpRemoteAddr = offer.address,
            rtpRemotePort = offer.port,
            amrTrackDesc = if (incoming == null) call.amrTrackDesc else offer.amrAnswerFmtp(call.amrTrack),
        )
        val mySdp = localAudioSdp(updated, if (incoming == null) 2 else ++incoming.sdpVersion, precondition,
            peerReady = peerReady)
        currentCall = updated.copy(sdp = mySdp)

        val headers = request.responseHeaders() + ("content-type" to listOf("application/sdp"))
        val response = SipResponse(200, "OK",
            if (precondition) headers + ("require" to listOf("precondition")) else headers, mySdp)
        sendCallResponse(response, writer)
        incoming?.updateResponse = response
        if (incoming != null && precondition) {
            incoming.peerReady = peerReady
            ringIncomingCall(updated, incoming)
        }
        return 0
    }

    @Synchronized
    private fun handleAck(request: SipRequest): Int {
        val id = SipDialogId.fromPeerRequest(request) ?: return 0
        val incoming = incomingFinals[id.callId] ?: return 0
        val inviteCseq = incoming.request.headers.getValue("cseq").first().substringBefore(' ')
        if (id != incoming.dialog.id || request.headers["cseq"]?.firstOrNull() != "$inviteCseq ACK" ||
            incoming.finalAcknowledged
        ) return 0
        if (!incoming.accepted && request.transactionKey()?.third != incoming.request.transactionKey()?.third) {
            return 0
        }
        incoming.finalAcknowledged = true
        if (!incoming.accepted) return 0
        if (incoming.localHangup) {
            sendIncomingHangupBye(incoming)
        } else if (incomingInvite === incoming && !callStopped.get()) {
            val call = currentCall ?: return 0
            callStarted.set(true)
            callDecodeThread(call)
            callEncodeThread(call)
        }
        return 0
    }

    @Synchronized
    private fun handleCancel(request: SipRequest, writer: OutputStream): Int {
        val call = currentCall ?: return 481
        val inviteCseq = call.callHeaders["cseq"]?.firstOrNull()?.substringBefore(' ')
        if (call.outgoing || request.headers["call-id"] != call.callHeaders["call-id"] ||
            request.headers["cseq"]?.firstOrNull() != "$inviteCseq CANCEL") return 481
        val headers = request.responseHeaders() + ("to" to call.callHeaders.getValue("to"))
        sendCallResponse(SipResponse(200, "OK", headers), writer)
        val incoming = incomingInvite
        if (!callStopped.get() && incoming?.accepted == false) {
            val response = SipResponse(487, "Request Terminated", call.callHeaders)
            sendIncomingFinal(call, incoming, response)
            stopCall(call)
        }
        return 0
    }

    @Synchronized
    private fun handleBye(request: SipRequest, writer: OutputStream): Int {
        val id = SipDialogId.fromPeerRequest(request) ?: return 481
        val respond = {
            sendCallResponse(SipResponse(200, "OK", request.responseHeaders()), writer)
        }
        val pending = incomingFinals[id.callId]
        val crossing = terminationTransactions.crossingBye(id) {
            rememberClosedDialog(id, refresh = true)
            if (pending?.dialog?.id == id) incomingFinals.remove(id.callId)
            respond()
        }
        if (crossing) return 0

        if (pending?.dialog?.id == id && pending.accepted) {
            rememberClosedDialog(id)
            incomingFinals.remove(id.callId)
            if (pending.localHangup && !pending.finalAcknowledged) {
                try {
                    respond()
                } finally {
                    Rlog.d(TAG, "call-id=${id.callId} completed by crossing BYE before INVITE ACK")
                    notifyCallEnded(id.callId, local = true)
                }
                return 0
            }
            if (incomingInvite === pending && !callStopped.get()) currentCall?.let { stopCall(it) }
            return 200
        }
        if (id in closingDialogs) return 200
        val call = currentCall ?: return 481
        val matches = if (call.outgoing) {
            val confirmed = outgoingInvite?.confirmedDialog
            if (confirmed != null) confirmed.id == id
            else SipDialogId.fromHeaders(call.callHeaders, "from", "to") == id
        } else {
            incomingInvite?.takeIf { it.accepted }?.dialog?.id == id
        }
        if (!matches) return 481
        rememberClosedDialog(id)
        if (!callStopped.get()) stopCall(call)
        return 200
    }

    private fun notifyCallEnded(callId: String, local: Boolean = false, status: Int? = null, message: String? = null) {
        val posted = myHandler.post {
            Rlog.d(TAG, "Dispatching call termination call-id=$callId local=$local status=$status")
            onCancelledCall?.invoke(callId, local, status, message)
        }
        if (!posted) Rlog.e(TAG, "Could not dispatch call termination call-id=$callId")
    }

    private fun stopCall(call: Call, local: Boolean = false) {
        if (call.outgoing) {
            outgoingInvite?.let { endOutgoingCall(it, local) }
            return
        }
        callStopped.set(true)
        callStarted.set(false)
        closeCallMedia(call, call.rtpSocket)
        // Retain the final incoming INVITE response for retransmissions.
        if (incomingInvite?.ringing == true) {
            notifyCallEnded(call.callHeaders.getValue("call-id").first(), local)
        }
    }

    private fun endOutgoingCall(
        invite: OutgoingInvite, local: Boolean = false, status: Int? = null, message: String? = null,
        keepResponseCallback: Boolean = false, notifyFramework: Boolean = true,
    ) {
        if (outgoingInvite !== invite) return
        val call = currentCall
        outgoingInvite = null
        callStopped.set(true)
        callStarted.set(false)
        currentCall = null
        if (!keepResponseCallback) {
            invite.responsesExpired = true
            cbLock.withLock { responseCallbacks -= invite.id }
        }
        closeCallMedia(call, invite.rtpSocket)
        if (notifyFramework) notifyCallEnded(invite.id, local, status, message)
    }

    private fun closeCallMedia(call: Call?, rtpSocket: DatagramSocket?) {
        rtpSocket?.close()
        try {
            call?.imsMediaSession?.let { imsMediaManager.closeSession(it) }
        } catch (e: RuntimeException) {
            Rlog.w(TAG, "Could not close call media session", e)
        }
    }

    data class Call(
        val outgoing: Boolean,
        val callHeaders: SipHeadersMap,
        val sdp: ByteArray,
        val amrTrack: Int,
        val amrTrackDesc: String,
        val dtmfTrack: Int?,
        val dtmfTrackDesc: String?,
        val rtpRemoteAddr: InetAddress,
        val rtpRemotePort: Int,
        val rtpSocket: DatagramSocket,
        val hasEarlyMedia: Boolean,
        val amrOctetAligned: Boolean = false,
        val imsMediaSession: ImsMediaSession? = null
    )


    @SuppressLint("MissingPermission")
    private fun callEncodeThread(call: Call) {
        val socket = call.rtpSocket
        fun activeCall(): Call? = currentCall?.takeIf {
            it.rtpSocket === socket && !socket.isClosed && !callStopped.get()
        }
        thread {
            var sequenceNumber = Random.nextInt(65536)
            var timestamp = Random.nextInt()
            val ssrc = Random.nextInt()

            fun sendPayload(target: Call, payload: ByteArray, marker: Boolean = false): Boolean {
                val packet = AmrNbRtp.packet(payload, target.amrTrack, marker, sequenceNumber, timestamp, ssrc)
                try {
                    socket.send(DatagramPacket(packet, packet.size, target.rtpRemoteAddr, target.rtpRemotePort))
                } catch (e: SocketException) {
                    if (socket.isClosed) return false
                    throw e
                }
                sequenceNumber++
                return true
            }

            // Preserve empty RTP during early media preconditions, before opening the mic.
            val noData = byteArrayOf(0x7c)
            while (!callStarted.get()) {
                Thread.sleep(20)
                val target = activeCall() ?: return@thread
                if (callStarted.get()) break
                if (!sendPayload(target, AmrNbRtp.pack(noData, 0, target.amrOctetAligned))) return@thread
                timestamp += 160
            }

            val encoder = MediaCodec.createEncoderByType("audio/3gpp")
            val mediaFormat = MediaFormat.createAudioFormat("audio/3gpp", 8000, 1)
            mediaFormat.setInteger(MediaFormat.KEY_BIT_RATE, 12200)
            encoder.configure(mediaFormat, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            encoder.start()

            if (!callStarted.get() || activeCall() == null) {
                encoder.stop()
                encoder.release()
                return@thread
            }

            // Some builds omit the optional JNI library.
            val rnnNoise = try {
                Rnnoise()
            } catch (e: LinkageError) {
                Rlog.w(TAG, "RNNoise unavailable, using unfiltered call audio", e)
                null
            }

            // DANGER: Don't open the mic before the user acknowledged opening the call!

            val minBufferSize = AudioRecord.getMinBufferSize(8000, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT)
            val audioRecord = AudioRecord(MediaRecorder.AudioSource.VOICE_COMMUNICATION, 8000, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT, minBufferSize)

            synchronized(this@SipHandler) {
                if (!callStarted.get() || activeCall() == null) {
                    audioRecord.release()
                    rnnNoise?.close()
                    encoder.stop()
                    encoder.release()
                    return@thread
                }
                audioRecord.startRecording()
            }

            var firstSpeechPacket = true

            // AMR-NB uses 20 ms of 8 kHz, 16-bit mono PCM per frame.
            val amrFrameBytes = 320
            val frameSize = rnnNoise?.getFrameSize() ?: amrFrameBytes
            val bufferSize = if (rnnNoise == null) amrFrameBytes else ((minBufferSize + frameSize - 1) / frameSize) * frameSize
            val buffer = ByteArray(bufferSize)
            val bufferPostRnnoise = if (rnnNoise == null) buffer else ByteArray(bufferSize)
            Rlog.d(TAG, "Mic AudioRecord state=${audioRecord.state} recording=${audioRecord.recordingState} minBuf=$minBufferSize")
            while (true) {
                if (activeCall() == null) break
                val nRead = audioRecord.read(buffer,0, buffer.size)
                if (nRead <= 0) {
                    Rlog.w(TAG, "Mic read returned $nRead, stopping uplink")
                    break
                }
                // Convert buffer from ByteArray to ShortArray
                rnnNoise?.processFrame(buffer, bufferPostRnnoise)

                var inBufIdx = encoder.dequeueInputBuffer(20_000)
                while (inBufIdx < 0 && activeCall() != null) {
                    inBufIdx = encoder.dequeueInputBuffer(20_000)
                }
                if (activeCall() == null) break
                val inBuf = encoder.getInputBuffer(inBufIdx)!!
                inBuf.clear()
                val nPut = minOf(nRead, inBuf.remaining())
                inBuf.put(bufferPostRnnoise, 0, nPut)

                // Fake timestamp but it is not appearing in the output stream anyway
                encoder.queueInputBuffer(inBufIdx, 0, nPut, System.nanoTime() / 1000, 0)

                val outBufInfo = MediaCodec.BufferInfo()
                val outBufIdx = encoder.dequeueOutputBuffer(outBufInfo, 0)
                if (outBufIdx >= 0) {
                    if (outBufInfo.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG != 0 || outBufInfo.size == 0) {
                        encoder.releaseOutputBuffer(outBufIdx, false)
                        continue
                    }
                    val outBuf = encoder.getOutputBuffer(outBufIdx)!!
                    val encoderData = ByteArray(outBufInfo.size)
                    outBuf.position(outBufInfo.offset)
                    outBuf.get(encoderData)
                    encoder.releaseOutputBuffer(outBufIdx, false)

                    var bufPos = 0
                    while (bufPos < encoderData.size) {
                        val target = activeCall() ?: break
                        val header = encoderData[bufPos]
                        val encodedFrameSize = AmrNbRtp.storageFrameSize(header)
                        if (encodedFrameSize == 0 || encodedFrameSize > encoderData.size - bufPos) {
                            Rlog.w(TAG, "Invalid AMR-NB frame in encoder output")
                            break
                        }
                        val ft = AmrNbRtp.frameType(header)
                        if (ft != AmrNbRtp.NO_DATA) {
                            val marker = firstSpeechPacket && ft in 0..7
                            val payload = AmrNbRtp.pack(encoderData, bufPos, target.amrOctetAligned)
                            if (!sendPayload(target, payload, marker)) break
                            if (marker) firstSpeechPacket = false
                        }
                        timestamp += 160
                        bufPos += encodedFrameSize
                    }
                }
            }
            audioRecord.stop()
            audioRecord.release()
            rnnNoise?.close()
            encoder.stop()
            encoder.release()
        }
    }

    @Volatile
    var currentCall: Call? = null
        private set
    fun acceptCall(callId: String) {
        thread {
            synchronized(this@SipHandler) {
                val call = currentCall ?: return@thread
                val incoming = incomingInvite ?: return@thread
                if (incoming.dialog.id.callId != callId || call.outgoing || callStopped.get() ||
                    !incoming.ringing || incoming.accepted
                ) return@thread

                Rlog.d(TAG, "Accepting call")
                val myHeaders = call.callHeaders
                val myHeaders3 = myHeaders - "rseq" - "security-verify" + """
                    Session-Expires: 900;refresher=uas
                    P-Preferred-Identity: <$mySip>
                    Content-Type: application/sdp
                    """.toSipHeadersMap()

                // Normally we shouldn't send again the SDP. With "precondition" feature flag, the SDP in 183 Session Progress (then updated in UPDATE) should be used instead
                // But for some yet unknown reason, I need to do it (even though it contradicts my pcaps)
                val msg3 =
                    SipResponse(
                        statusCode = 200,
                        statusString = "OK",
                        headersParam = myHeaders3,
                        body = call.sdp
                    )
                sendIncomingFinal(call, incoming, msg3)
            }
        }
    }

    private fun prack(resp: SipResponse, cseq: Int) {
        val who = extractDestinationFromContact(resp.headers["contact"]!![0])
        val callId = resp.headers["call-id"]!![0]
        val rseq = resp.headers["rseq"]!![0]
        val whatToPrack = "$rseq ${resp.headers["cseq"]!![0]}"
        val msg =
            SipRequest(
                SipMethod.PRACK,
                who,
                headersParam = commonHeaders + """
                    RAck: $whatToPrack
                    CSeq: $cseq PRACK
                    Require: sec-agree
                    To: ${resp.headers["to"]!![0]}
                    From: ${resp.headers["from"]!![0]}
                    Call-Id: $callId
                    """.toSipHeadersMap()
            )
        sendCallRequest(msg)
    }

    @Synchronized
    fun rejectCall(callId: String) {
        val call = currentCall ?: return
        val incoming = incomingInvite ?: return
        if (call.outgoing || callStopped.get() || incoming.accepted || incoming.dialog.id.callId != callId) return
        val response = SipResponse(486, "Busy Here", call.callHeaders)
        sendIncomingFinal(call, incoming, response)
        stopCall(call, local = true)
    }

    @Synchronized
    fun terminateCall(callId: String) {
        val invite = outgoingInvite
        if (invite?.id == callId) {
            invite.localHangup = true
            val sent = invite.request != null
            val dialog = invite.confirmedDialog
            if (sent) retainInviteResponses(invite)
            endOutgoingCall(invite, local = true, keepResponseCallback = sent, notifyFramework = dialog == null)
            if (dialog == null) {
                if (sent) cancelOutgoingInvite(invite)
            } else {
                sendBye(dialog, invite.nextCseq(dialog.id.remoteTag)) { notifyCallEnded(callId, local = true) }
            }
            return
        }
        val call = currentCall ?: return
        val incoming = incomingInvite ?: return
        if (callStopped.get() || call.outgoing || incoming.dialog.id.callId != callId) return
        if (!incoming.accepted) {
            rejectCall(callId)
            return
        }
        incoming.localHangup = true
        callStopped.set(true)
        callStarted.set(false)
        currentCall = null
        incomingInvite = null
        closeCallMedia(call, call.rtpSocket)
        if (incoming.finalAcknowledged) sendIncomingHangupBye(incoming)
    }

    private fun retainInviteResponses(invite: OutgoingInvite) {
        val retention = ++invite.retention
        myHandler.postDelayed({
            synchronized(this) {
                if (invite.retention != retention) return@synchronized
                invite.responsesExpired = true
                cbLock.withLock { responseCallbacks -= invite.id }
            }
        }, SIP_TRANSACTION_TIMEOUT)
    }

    private fun cancelOutgoingInvite(invite: OutgoingInvite) {
        if (!invite.provisionalReceived || invite.finalReceived || invite.cancelSent) return
        invite.cancelSent = true
        sendTerminationRequest(checkNotNull(invite.request).cancelForInvite(), invite.connection)
        retainInviteResponses(invite)
    }

    /*
    Note: local/remote none/sendrecv are the precondition extension status.
    They basically mean that local/remote are pre-allocating resources before fulfilling the call

    Outgoing call process:
    (Note: If not specified, Requests are local => remote, response are remote => local)
    1. INVITE with SDP containing none current status, and all tracks we can support
    2. (useless) 100 Trying
    3. 183 Session Progress with SDP containing none current status, but selected one track and Rseq
    4. PRACK 183's RSeq and wait for its 200 OK PRACK
    5. UPDATE with SDP containing local sendrecv and remote none (We're starting decoding/encoding, but don't open mic)
    6. 200 OK UPDATE with SDP containing local sendrecv and remote sendrecv (precondition fullfilled)
    7. 183 Session Progress on the INVITE (no SDP, no PRACK)
    8. UPDATE from remote to local with final SDP (precondition infos can be absent)
    9. 200 OK UPDATE from local to remote with our final SDP
    10. 180 Ringing on INVITE (meaning it's actually ringing on the other side)
    11. 200 OK on INVITE (meaning the call is accepted) (opening mic)
    12. ACK (no answer?)

    Call is now running
    During call, remote will regularly send 200 OK on INVITE to keep alive (we have the timer extension enabled)
    We probably need to keep sending UPDATE-s regularly to keep alive
     */

    private fun callTargetUri(number: String): String {
        val digits = number.filter { it.isDigit() || it == '+' }
        return when {
            digits.startsWith("+") -> "tel:$digits"
            else -> "tel:$digits;phone-context=ims.mnc$mnc.mcc$mcc.3gppnetwork.org"
        }
    }

    @Synchronized
    fun call(phoneNumber: String, callId: String, onProgress: (Int) -> Unit) {
        if ((currentCall != null && !callStopped.get()) || outgoingInvite != null) {
            notifyCallEnded(callId, status = 486, message = "Busy Here")
            return
        }
        currentCall = null
        incomingInvite = null
        val invite = OutgoingInvite(callId)
        outgoingInvite = invite
        callStopped.set(false)
        callStarted.set(false)
        thread {
            try {
                sendInvite(phoneNumber, invite, onProgress)
            } catch (e: Exception) {
                Rlog.w(TAG, "Could not send INVITE", e)
                synchronized(this@SipHandler) {
                    endOutgoingCall(invite, status = 503, message = "Could not send INVITE")
                }
            }
        }
    }

    private fun sendInvite(phoneNumber: String, invite: OutgoingInvite, onProgress: (Int) -> Unit) {
        synchronized(this) {
            if (outgoingInvite !== invite) return
            val rtpSocket = DatagramSocket(0, localAddr)
            invite.rtpSocket = rtpSocket
            network.bindSocket(rtpSocket)

            val amrTrack = 97
            val amrTrackDesc = "fmtp:$amrTrack mode-change-capability=2;octet-align=0;max-red=0"
            val dtmfTrack = 100
            val dtmfTrackDesc = "fmtp:$dtmfTrack 0-15"
            val allTracks = listOf(amrTrack,dtmfTrack).sorted()

            val ipType = if(localAddr is Inet6Address) "IP6" else "IP4"

            val sdpVersion = 2
            val localSdp = """
v=0
o=- 1 $sdpVersion IN $ipType ${socket.gLocalAddr().hostAddress}
s=phh voice call
c=IN $ipType ${socket.gLocalAddr().hostAddress}
b=AS:38
b=RS:0
b=RR:0
t=0 0
m=audio ${rtpSocket.localPort} RTP/AVP ${allTracks.joinToString(" ")}
b=AS:38
b=RS:0
b=RR:0
a=ptime:20
a=maxptime:240
a=rtpmap:$amrTrack AMR/8000/1
a=rtpmap:$dtmfTrack telephone-event/8000
a=$amrTrackDesc
a=$dtmfTrackDesc
a=curr:qos local none
a=curr:qos remote none
a=des:qos optional local sendrecv
a=des:qos optional remote sendrecv
a=sendrecv
                       """

            val to = callTargetUri(phoneNumber)
            val sipInstance = "<urn:gsma:imei:${imei.substring(0, 8)}-${imei.substring(8, 14)}-0>"
            val local =
                if(socket.gLocalAddr() is Inet6Address)
                    "[${socket.gLocalAddr().hostAddress}]:${serverSocket.localPort}"
                else
                    "${socket.gLocalAddr().hostAddress}:${serverSocket.localPort}"
            val transport = if (socket is SipConnectionTcp) "tcp" else "udp"
            val contactTel =
                """<sip:$myTel@$local;transport=$transport>;expires=600000;+sip.instance="$sipInstance";+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";+g.3gpp.smsip;audio"""
            val myHeaders = commonHeaders +
                """
                    From: <$mySip>
                    To: <$to>
                    P-Preferred-Identity: <$mySip>
                    P-Asserted-Identity: <$mySip>
                    Expires: 600000
                    Require: sec-agree
                    Proxy-Require: sec-agree
                    Allow: INVITE, ACK, CANCEL, BYE, UPDATE, REFER, NOTIFY, MESSAGE, PRACK, OPTIONS
                    P-Early-Media: supported
                    Content-Type: application/sdp
                    Session-Expires: 900
                    Supported: 100rel, replaces, timer, precondition
                    Accept: application/sdp
                    Min-SE: 90
                    Accept-Contact: *;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"
                    P-Preferred-Service: urn:urn-7:3gpp-service.ims.icsi.mmtel
                    Contact: $contactTel
                    """.toSipHeadersMap() + ("call-id" to listOf(invite.id)) - "p-asserted-identity"
            // P-Preferred-Service: urn:urn-7:3gpp-service.ims.icsi.mmtel
            // Accept-Contact: *;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"
            val msg =
                SipRequest(
                    SipMethod.INVITE,
                    to,
                    myHeaders,
                    localSdp.toSdpBody()
                )
            val callId = msg.headers.getValue("call-id").first()
            val inviteCseq = msg.headers.getValue("cseq").first()
            val connection = socket
            invite.connection = connection
            invite.request = msg
            invite.initialCseq = inviteCseq.substringBefore(' ').toInt()
            var respInFlight: SipResponse? = null
            var inviteAccepted = false
            var mediaStarted = false
            fun startMediaOnce(call: Call) {
                if (mediaStarted) return
                mediaStarted = true
                callDecodeThread(call)
                callEncodeThread(call)
            }
            fun handleCallResponse(r: SipResponse): Boolean {
                if (invite.responsesExpired) return false
                val active = outgoingInvite === invite
                var resp = r
                var cseq = resp.headers["cseq"]?.firstOrNull() ?: return false
                val responseToInvite = cseq == inviteCseq
                if (responseToInvite && r.statusCode in 100..199) {
                    if (invite.finalReceived) return false
                    invite.provisionalReceived = true
                    if (invite.localHangup) cancelOutgoingInvite(invite)
                }
                if (responseToInvite && r.statusCode >= 200 && !invite.finalReceived) {
                    invite.finalReceived = true
                    if (!active) retainInviteResponses(invite)
                }

                if (responseToInvite && r.statusCode in 300..699) {
                    try {
                        sendCallRequest(msg.ackForFinalFailure(r), connection.gWriter())
                    } finally {
                        if (active && !inviteAccepted) {
                            retainInviteResponses(invite)
                            endOutgoingCall(invite, status = r.statusCode, message = r.statusString,
                                keepResponseCallback = true)
                        }
                    }
                    return false
                }

                val inviteSuccess = responseToInvite && r.statusCode in 200..299
                if (inviteSuccess) {
                    val dialog = SipDialog.outgoing(msg, r) ?: return false
                    val previousAck = invite.successAcks[dialog.id]
                    if (previousAck != null) {
                        sendCallRequest(previousAck)
                        return false
                    }
                    val ack = dialog.request(SipMethod.ACK, invite.initialCseq, myHeaders)
                    sendCallRequest(ack)
                    invite.successAcks[dialog.id] = ack
                    if (!active || invite.confirmedDialog != null) {
                        sendBye(dialog, invite.nextCseq(dialog.id.remoteTag))
                        return false
                    }
                    invite.confirmedDialog = dialog
                    Rlog.d(TAG, "Invite got SUCCESS")
                } else if (!active) {
                    // A reliable provisional response can cross the CANCEL and still needs PRACK.
                    if (invite.localHangup && responseToInvite && r.statusCode in 101..199 &&
                        r.headers["rseq"]?.isNotEmpty() == true && respInFlight?.headers?.get("rseq") != r.headers["rseq"]
                    ) {
                        respInFlight = r
                        prack(r, invite.nextCseq(r.headers.dialogTag("to").orEmpty()))
                    }
                    return false
                }

                var rseqHandled = false
                // If we stopped our process to PRACK a response, start again processing it
                if (cseq.endsWith(" PRACK")) {
                    if (r.statusCode < 200) return false
                    resp = respInFlight ?: return false
                    respInFlight = null
                    if (r.statusCode !in 200..299) return false
                    cseq = resp.headers["cseq"]!![0]
                    rseqHandled = true
                }

                if (cseq.contains("ACK")) return  false

                if (!inviteSuccess) {
                    Rlog.d(TAG, "Invite got status ${resp.statusCode} = ${resp.statusString}")
                    if (resp.statusCode >= 300) return false
                }

                if (inviteAccepted && (cseq == inviteCseq || cseq.endsWith(" UPDATE"))) return false

                if (resp.statusCode in 101..199 && resp.headers["rseq"]?.isNotEmpty() == true && !rseqHandled) {
                    respInFlight = resp
                    prack(resp, invite.nextCseq(resp.headers.dialogTag("to").orEmpty()))
                    return false
                }

                val isPrecondition = resp.hasOption("require", "precondition")
                val peerSdp = if (resp.hasSdp()) resp.body.parseAudioSdp() else null
                val negotiatedAmr = peerSdp?.payloadsFor("AMR/8000")?.firstOrNull(peerSdp::supportsAmr)
                if (cseq == inviteCseq && resp.statusCode in 180..183) {
                    val status = resp.statusCode
                    myHandler.post { onProgress(status) }
                }
                if (peerSdp == null || negotiatedAmr == null) {
                    if (inviteSuccess) {
                        inviteAccepted = true
                        val negotiated = currentCall?.takeIf { it.rtpSocket === rtpSocket }
                        if (resp.body.isEmpty() && negotiated != null) {
                            callStarted.set(true)
                            startMediaOnce(negotiated)
                            myHandler.post { onProgress(200) }
                        } else {
                            Rlog.w(TAG, "No usable SDP for the accepted INVITE")
                            invite.confirmedDialog?.let { sendBye(it, invite.nextCseq(it.id.remoteTag)) }
                            retainInviteResponses(invite)
                            endOutgoingCall(invite, status = 488, message = "No usable SDP",
                                keepResponseCallback = true)
                        }
                    }
                    return false
                }

                val respSdp = resp.body.toString(Charsets.UTF_8).lines()
                val rtpRemoteAddr = peerSdp.address
                val rtpRemotePort = peerSdp.port
                val call = Call(
                    outgoing = true,
                    amrTrack = negotiatedAmr,
                    amrTrackDesc = peerSdp.amrAnswerFmtp(negotiatedAmr),
                    amrOctetAligned = peerSdp.octetAligned(negotiatedAmr),
                    dtmfTrack = dtmfTrack,
                    dtmfTrackDesc = dtmfTrackDesc,
                    callHeaders = myHeaders - "require" - "content-type" + ("from" to resp.headers["from"]!!) + ("to" to resp.headers["to"]!!) + ("call-id" to resp.headers["call-id"]!!),
                    rtpRemoteAddr = rtpRemoteAddr,
                    rtpRemotePort = rtpRemotePort,
                    rtpSocket = rtpSocket,
                    sdp = resp.body,
                    hasEarlyMedia = resp.headers["p-early-media"]?.isNotEmpty() == true
                )
                currentCall = call
                if (inviteSuccess) {
                    inviteAccepted = true
                    callStarted.set(true)
                    myHandler.post { onProgress(200) }
                }

                // This isn't the answer to our INVITE, but to our later precondition UPDATE
                // TODO Actually check cseq
                if (cseq.endsWith(" UPDATE")) return false

                if(isPrecondition && resp.statusCode == 183) {
                    Rlog.d(TAG, "Handling precondition...")
                    val peerLocal = respSdp.firstOrNull { it.startsWith("a=curr:qos local ") }
                        ?.substringAfterLast(' ')
                    val peerRemote = respSdp.firstOrNull { it.startsWith("a=curr:qos remote ") }
                        ?.substringAfterLast(' ')
                    startMediaOnce(call)

                    if (peerRemote == "none") {
                        val contact = resp.headers["contact"]?.firstOrNull()
                            ?: return false
                        var newSdp = localSdp
                            .replaceFirst("o=- 1 $sdpVersion ", "o=- 1 ${sdpVersion + 1} ")
                            .replace("a=curr:qos local none", "a=curr:qos local sendrecv")
                            .replace("a=curr:qos remote none", "a=curr:qos remote ${peerLocal ?: "none"}")
                        for ((local, remote) in listOf("local" to "remote", "remote" to "local")) {
                            val peerDesired = respSdp.filter {
                                it.startsWith("a=des:qos ") && it.split(' ').getOrNull(2) == remote
                            }.map {
                                val direction = it.substringAfterLast(' ')
                                val localDirection = when (direction) {
                                    "send" -> "recv"
                                    "recv" -> "send"
                                    else -> direction
                                }
                                "${it.substringBefore(" $remote ")} $local $localDirection"
                            }
                            if (peerDesired.isNotEmpty()) {
                                newSdp = newSdp.replace(
                                    "a=des:qos optional $local sendrecv", peerDesired.joinToString("\n"),
                                )
                            }
                        }
                        val msg2 =
                            SipRequest(
                                SipMethod.UPDATE,
                                extractDestinationFromContact(contact),
                                call.callHeaders + mapOf(
                                    "content-type" to listOf("application/sdp"),
                                    "cseq" to listOf("${invite.nextCseq(resp.headers.dialogTag("to").orEmpty())} UPDATE"),
                                ),
                                newSdp.toSdpBody()
                            )
                        sendCallRequest(msg2)
                    }

                    return false
                }

                if (inviteSuccess || (!isPrecondition && resp.statusCode in 180..189)) {
                    startMediaOnce(call)
                }

                return false // Return true when we want to stop receiving messages for that call
            }
            setResponseCallback(callId) { response ->
                synchronized(this@SipHandler) {
                    try {
                        handleCallResponse(response)
                    } catch (e: IOException) {
                        Rlog.w(TAG, "Could not handle INVITE response", e)
                        endOutgoingCall(invite, status = 503, message = "SIP transport error")
                        false
                    }
                }
            }
            sendCallRequest(msg, connection.gWriter())
        }
    }

    private fun callDecodeThread(call: Call) {
        val rtpSocket = call.rtpSocket
        thread {
            val minBufferSize = AudioTrack.getMinBufferSize(8000, AudioFormat.CHANNEL_OUT_MONO, AudioFormat.ENCODING_PCM_16BIT)
            val audioTrack = AudioTrack(AudioManager.STREAM_VOICE_CALL, 8000, AudioFormat.CHANNEL_OUT_MONO, AudioFormat.ENCODING_PCM_16BIT, minBufferSize, AudioTrack.MODE_STREAM)
            audioTrack.play()

            val decoder = MediaCodec.createDecoderByType("audio/3gpp")
            val mediaFormat = MediaFormat.createAudioFormat("audio/3gpp", 8000, 1)
            decoder.configure(mediaFormat, null, null, 0)
            decoder.start()

            while(true) {
                if (callStopped.get() || currentCall?.rtpSocket !== rtpSocket) break
                val dgramBuf = ByteArray(2048)
                val dgram = DatagramPacket(dgramBuf, dgramBuf.size)
                try {
                    rtpSocket.receive(dgram)
                } catch (e: SocketException) {
                    if (rtpSocket.isClosed) break
                    throw e
                }

                val active = currentCall?.takeIf { it.rtpSocket === rtpSocket } ?: break
                if (!active.outgoing && (dgram.address != active.rtpRemoteAddr || dgram.port != active.rtpRemotePort)) continue
                if (dgram.length < 14) continue
                val pt = dgramBuf[1].toUByte().toInt() and 0x7f
                if (pt != active.amrTrack) continue
                Rlog.d(TAG, "Received RTP data is length ${dgram.length} pt is $pt")

                val offset = AmrNbRtp.RTP_HEADER_BYTES
                val data = AmrNbRtp.unpack(dgramBuf, offset, dgram.length - offset, active.amrOctetAligned)
                    ?: continue
                var inBufIndex = decoder.dequeueInputBuffer(20_000)
                while (inBufIndex < 0 && currentCall?.rtpSocket === rtpSocket && !rtpSocket.isClosed) {
                    inBufIndex = decoder.dequeueInputBuffer(20_000)
                }
                if (currentCall?.rtpSocket !== rtpSocket || rtpSocket.isClosed) break
                //Rlog.d(TAG, "Got decoding input buffer $inBufIndex")
                val inBuf = decoder.getInputBuffer(inBufIndex)!!
                inBuf.clear()
                inBuf.put(data)
                decoder.queueInputBuffer(inBufIndex, 0, data.size, 0, 0)

                //TODO: Support DTX (comfort noise frames that don't repeat)
                //TODO: Can we receive multiple outs per in?
                val outBufInfo = MediaCodec.BufferInfo()
                val outBufIndex = decoder.dequeueOutputBuffer(outBufInfo, 0)
                //Rlog.d(TAG, "Got decoding output buffer $outBufIndex")
                if (outBufIndex >= 0) {
                    val outBuf = decoder.getOutputBuffer(outBufIndex)!!
                    audioTrack.write(outBuf, outBufInfo.size, AudioTrack.WRITE_BLOCKING)
                    decoder.releaseOutputBuffer(outBufIndex, false)
                }
            }
            audioTrack.stop()
            audioTrack.release()
            decoder.stop()
            decoder.release()
        }
    }

    fun extractDestinationFromContact(contact: String): String {
        val r = Regex(".*<(sip:[^>]*)>.*")
        return r.find(contact)!!.groups[1]!!.value
    }

    val callStopped = AtomicBoolean(false)
    val callStarted = AtomicBoolean(false)
    private class IncomingInvite(
        val request: SipRequest,
        val dialog: SipDialog,
        val responseWriter: OutputStream,
        val caller: String,
        val precondition: Boolean,
        val requires100rel: Boolean,
        var peerReady: Boolean,
        var pendingRseq: Int?,
        var sdpVersion: Int = 1,
        val acknowledgedRseqs: MutableSet<Int> = mutableSetOf(),
        var ringing: Boolean = false,
        var accepted: Boolean = false,
        var localHangup: Boolean = false,
        var finalAcknowledged: Boolean = false,
        var inviteResponse: SipResponse? = null,
        var updateResponse: SipResponse? = null,
    )

    private var incomingInvite: IncomingInvite? = null
    private class OutgoingInvite(val id: String) {
        lateinit var connection: SipConnection
        var rtpSocket: DatagramSocket? = null
        var request: SipRequest? = null
        var initialCseq = 0
        private val localCseqs = mutableMapOf<String, Int>()
        var localHangup = false
        var provisionalReceived = false
        var finalReceived = false
        var cancelSent = false
        var retention = 0
        var responsesExpired = false
        var confirmedDialog: SipDialog? = null
        val successAcks = mutableMapOf<SipDialogId, SipRequest>()

        fun nextCseq(remoteTag: String): Int {
            val cseq = localCseqs.getOrDefault(remoteTag, initialCseq) + 1
            localCseqs[remoteTag] = cseq
            return cseq
        }
    }
    private var outgoingInvite: OutgoingInvite? = null

    private fun localAudioSdp(
        call: Call, version: Int, precondition: Boolean, peerReady: Boolean, localReady: Boolean = true,
    ): ByteArray {
        val address = call.rtpSocket.localAddress
        val ipType = if (address is Inet6Address) "IP6" else "IP4"
        val host = address.hostAddress?.substringBefore('%')
        val tracks = listOfNotNull(call.amrTrack, call.dtmfTrack).sorted().joinToString(" ")
        val lines = mutableListOf(
            "v=0",
            "o=- 1 $version IN $ipType $host",
            "s=phh voice call",
            "c=IN $ipType $host",
            "b=AS:38",
            "b=RS:0",
            "b=RR:0",
            "t=0 0",
            "m=audio ${call.rtpSocket.localPort} RTP/AVP $tracks",
            "b=AS:38",
            "b=RS:0",
            "b=RR:0",
            "a=rtpmap:${call.amrTrack} AMR/8000/1",
            "a=${call.amrTrackDesc}",
            "a=ptime:20",
            "a=maxptime:${if (call.outgoing) 240 else 20}",
        )
        call.dtmfTrack?.let { lines += "a=rtpmap:$it telephone-event/8000" }
        call.dtmfTrackDesc?.let { lines += "a=$it" }
        if (precondition) {
            val local = if (localReady) "sendrecv" else "none"
            val remote = if (peerReady) "sendrecv" else "none"
            lines += listOf(
                "a=curr:qos local $local",
                "a=curr:qos remote $remote",
                "a=des:qos mandatory local sendrecv",
                "a=des:qos mandatory remote sendrecv",
            )
            if (!peerReady) lines += "a=conf:qos remote sendrecv"
        }
        return (lines + "a=sendrecv").joinToString("\n").toSdpBody()
    }

    @Synchronized
    private fun handleCall(request: SipRequest, writer: OutputStream): Int {
        val headers = request.responseHeaders()
        val callId = headers["call-id"]?.firstOrNull() ?: return 400
        incomingFinals[callId]?.let { incoming ->
            if (request.transactionKey() != incoming.request.transactionKey()) return 488
            incoming.inviteResponse?.let { sendCallResponse(it, writer) }
            return 0
        }
        val previous = currentCall
        if (previous != null && previous.callHeaders["call-id"]?.firstOrNull() == callId) {
            if (previous.callHeaders["cseq"] != headers["cseq"]) return 488
            incomingInvite?.inviteResponse?.let { sendCallResponse(it, writer) }
            return 0
        }
        if ((previous != null && !callStopped.get()) || outgoingInvite != null) return 486
        if (!request.hasSdp()) return 415

        val offer = request.body.parseAudioSdp() ?: return 488
        val offeredAmr = offer.payloadsFor("AMR/8000").filter(offer::supportsAmr)
        val amrTrack = offeredAmr.firstOrNull { !offer.octetAligned(it) }
            ?: offeredAmr.firstOrNull() ?: return 488
        val octetAligned = offer.octetAligned(amrTrack)
        val dtmfTrack = offer.payloadsFor("telephone-event/8000").firstOrNull()
        val from = headers["from"]?.firstOrNull() ?: return 400
        val to = headers["to"]?.firstOrNull() ?: return 400
        if (headers.dialogTag("from").isNullOrEmpty() || headers["cseq"].isNullOrEmpty()) return 400
        if (headers.dialogTag("to") != null) return 481
        val caller = Regex("(?:sip|tel):([^@;>]+)").find(from)?.groupValues?.get(1) ?: return 400

        val requires100rel = request.hasOption("require", "100rel")
        val precondition = request.hasOption("require", "precondition") ||
            offer.attributes.any { it.startsWith("des:qos mandatory ") }
        val supports100rel = requires100rel || request.hasOption("supported", "100rel")
        if (precondition && !supports100rel) return 580
        val rseq = if (precondition || requires100rel) reliableSequenceCounter++ else null
        val peerReady = "curr:qos local sendrecv" in offer.attributes
        val taggedHeaders = headers + ("to" to listOf("$to;tag=${randomBytes(6).toHex()}"))
        val dialog = SipDialog.incoming(request, taggedHeaders) ?: return 400
        val responseWriter = writer
        val incoming = IncomingInvite(request, dialog, responseWriter, caller, precondition, requires100rel, peerReady, rseq)
        sendCallResponse(SipResponse(100, "Trying", taggedHeaders), responseWriter)

        val rtpSocket = DatagramSocket(0, localAddr)
        try {
            network.bindSocket(rtpSocket)
        } catch (e: IOException) {
            rtpSocket.close()
            Rlog.w(TAG, "Could not bind incoming RTP socket", e)
            return 500
        }

        val sipAddress = socket.gLocalAddr()
        val host = if (sipAddress is Inet6Address) "[${sipAddress.hostAddress}]" else sipAddress.hostAddress
        val transport = if (socket is SipConnectionTcp) "tcp" else "udp"
        val sipInstance = "<urn:gsma:imei:${imei.substring(0, 8)}-${imei.substring(8, 14)}-0>"
        val contact = """<sip:$imsi@$host:${serverSocket.localPort};transport=$transport>;expires=600000;+sip.instance="$sipInstance";+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";+g.3gpp.smsip;+g.3gpp.mid-call;+g.3gpp.srvcc-alerting;+g.3gpp.ps2cs-srvcc-orig-pre-alerting;audio"""
        val call = Call(
            outgoing = false,
            callHeaders = taggedHeaders + """
                Contact: $contact
                Allow: INVITE, ACK, CANCEL, BYE, UPDATE, REFER, NOTIFY, INFO, MESSAGE, PRACK, OPTIONS
                Supported: 100rel, replaces, timer, precondition
            """.toSipHeadersMap() + request.headers.filterKeys { it == "record-route" },
            sdp = ByteArray(0),
            amrTrack = amrTrack,
            amrTrackDesc = offer.amrAnswerFmtp(amrTrack),
            dtmfTrack = dtmfTrack,
            dtmfTrackDesc = dtmfTrack?.let { "fmtp:$it 0-15" },
            rtpRemoteAddr = offer.address,
            rtpRemotePort = offer.port,
            rtpSocket = rtpSocket,
            hasEarlyMedia = request.headers["p-early-media"]?.isNotEmpty() == true,
            amrOctetAligned = octetAligned,
        )
        val sdp = localAudioSdp(call, incoming.sdpVersion, precondition, peerReady, localReady = peerReady)
        val configured = call.copy(sdp = sdp)
        incomingInvite = incoming
        callStarted.set(false)
        callStopped.set(false)
        currentCall = configured

        if (precondition) {
            val response = SipResponse(183, "Session Progress", call.callHeaders + """
                Content-Type: application/sdp
                Require: 100rel, precondition
                RSeq: $rseq
            """.toSipHeadersMap(), sdp)
            incoming.inviteResponse = response
            sendCallResponse(response, responseWriter)
            retransmitUntilAcknowledged(configured, incoming, response)
        }
        ringIncomingCall(configured, incoming)
        return 0
    }

    fun handleSms(request: SipRequest): Int {
        val sms = request.body.SipSmsDecode()
        if (sms == null) {
            Rlog.w(TAG, "Could not decode sms pdu")
            return 500
        }
        Rlog.d(TAG, "Decoded SMS type ${sms.type}, ${sms.pdu?.toString()}")
        when (sms.type) {
            SmsType.RP_DATA_FROM_NETWORK -> {
                val receivedCb = onSmsReceived
                if (receivedCb == null) {
                    Rlog.d(TAG, "No onSmsReceived callback!")
                    return 500
                }

                val token = smsLock.withLock { smsToken++ }
                val dest =
                    request.headers["from"]!![0]
                        .getParams()
                        .component1()
                        .trimStart('<')
                        .trimEnd('>')
                val callId = request.headers["call-id"]!![0]
                val cseq = request.headers["cseq"]!![0]
                smsHeadersMap[token] = smsHeaders(dest, callId, cseq)
                try {
                    receivedCb(token, "3gpp", sms.pdu!!)
                } catch(t: Throwable) {
                    Rlog.d(TAG, "Failed sending SMS to framework", t);
                }
            }
            SmsType.RP_ACK_FROM_NETWORK -> {
                try {
                    onSmsStatusReportReceived?.invoke(sms.ref.toInt(), "3gpp", ByteArray(2))
                } catch(t: Throwable) {
                    Rlog.d(TAG, "Failed sending SMS ACK to framework", t)
                }
            }
            SmsType.RP_ERROR_FROM_NETWORK -> {
                Rlog.d(TAG, "SMS error from network")
            }
            else -> return 500
        }
        return 200
    }

    fun sendSms(
        smsSmsc: String?,
        pdu: ByteArray,
        ref: Int,
        successCb: (() -> Unit),
        failCb: (() -> Unit)
    ) {
        val decodableSmsc = try {
            PhoneNumberUtils.numberToCalledPartyBCD(smsSmsc, PhoneNumberUtils.BCD_EXTENDED_TYPE_CALLED_PARTY); true
        } catch (t:Throwable) { false }

        val smsManager =
            ctxt.getSystemService(SmsManager::class.java).createForSubscriptionId(subId)
        val smscIdentity = try {
            val i = smsManager
                .javaClass.getMethod("getSmscIdentity")
                .invoke(smsManager) as Uri
            if (i.host == null) null else i
        } catch (t: Throwable) { null }
        Rlog.d(TAG, "Got smscIdentity $smscIdentity")
        // make ref up?
        val smsc =
            if (smsSmsc != null && decodableSmsc) smsSmsc
            else if (forceSmsc != null) forceSmsc
            else {
                try {
                    Rlog.d(TAG, "Got smsc $smscIdentity // host is ${smscIdentity?.host} // ${smscIdentity?.scheme} // ${smscIdentity?.path}")
                    smscIdentity!!.host!!
                } catch(t: Throwable) {
                    try {
                        Rlog.d(TAG, "getSmscIdentity failed", t)
                        val smscStr = smsManager.smscAddress
                        val smscMatchRegex = Regex("([0-9]+)")
                        Rlog.d(TAG, "Got smsc $smscStr, match ${smscMatchRegex.find(smscStr!!)}")
                        val match = smscMatchRegex.find(smscStr!!)!!
                        match.groupValues[1]
                    } catch(t: Throwable) {
                        Rlog.d(TAG, "smscAddress failed", t)
                        null
                    }
                }
            }

        // smsc
        val data = SipSmsEncodeSms(ref.toByte(), if(smsc == null) "" else "+$smsc", pdu)
        Rlog.d(TAG, "sending sms ${data.toHex()} to smsc $smsc")
        val dest =
            if(smscIdentity != null)
                "sip:$smscIdentity"
            else
                "sip:+$smsc@$realm"

        // "sip:ipsmgw.lte-lguplus.co.kr",
        val msg =
            SipRequest(
                SipMethod.MESSAGE,
                "sip:${smscIdentity ?: realm}",
                commonHeaders +
                    """
                    From: <$mySip>
                    To: <$dest>
                    P-Preferred-Identity: <$mySip>
                    P-Asserted-Identity: <$mySip>
                    Expires: 600000
                    Content-Type: application/vnd.3gpp.sms
                    Supported: sec-agree, path
                    Require: sec-agree
                    Proxy-Require: sec-agree
                    Allow: MESSAGE
                    Accept-Contact: *;+g.3gpp.smsip;require;explicit
                    Request-Disposition: no-fork
                    """.toSipHeadersMap(),
                data
            )
        setResponseCallback(
            msg.headers["call-id"]!![0],
            { resp: SipResponse ->
                if (resp.statusCode == 200 || resp.statusCode == 202) {
                    successCb()
                } else {
                    failCb()
                }
                true
            }
        )
        Rlog.d(TAG, "Sending $msg")
        synchronized(socket.gWriter()) { socket.gWriter().write(msg.toByteArray()) }
    }

    fun sendSmsAck(token: Int, ref: Int, error: Boolean): Unit {
        Rlog.d(TAG, "sending sms ack")
        val body = SipSmsEncodeAck(ref.toByte())
        val headers = smsHeadersMap.remove(token)
        if (headers == null) {
            // XXX return error?
            return
        }
        // do not send ack on error
        // Should we send an error report?
        if (error) {
            return
        }
        val msg =
            SipRequest(
                SipMethod.MESSAGE,
                headers.dest,
                commonHeaders +
                    """
                    Cseq: ${headers.cseq}
                    In-Reply-To: ${headers.callId}
                    Content-Type: application/vnd.3gpp.sms
                    Proxy-Require: sec-agree
                    Require: sec-agree
                    Allow: MESSAGE
                    Supported: path, gruu, sec-agree
                    Request-Disposition: no-fork
                    Accept-Contact: *;+g.3gpp.smsip
                    """.toSipHeadersMap(),
                body
            )
        // ignore response
        setResponseCallback(msg.headers["call-id"]!![0], { true })
        Rlog.d(TAG, "Sending $msg")
        synchronized(socket.gWriter()) { socket.gWriter().write(msg.toByteArray()) }
    }
}
