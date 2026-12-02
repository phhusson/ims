//SPDX-License-Identifier: GPL-2.0
package me.phh.ims

import android.os.Bundle
import android.os.Message
import android.telephony.Rlog
import android.telephony.ims.ImsCallProfile
import android.telephony.ims.ImsCallSessionListener
import android.telephony.ims.ImsReasonInfo
import android.telephony.ims.ImsStreamMediaProfile
import android.telephony.ims.feature.ImsFeature
import android.telephony.ims.stub.ImsCallSessionImplBase
import android.telephony.ims.stub.ImsMultiEndpointImplBase
import android.telephony.ims.stub.ImsRegistrationImplBase.REGISTRATION_TECH_LTE
import android.telephony.ims.stub.ImsSmsImplBase
import android.telephony.ims.stub.ImsUtImplBase
import me.phh.sip.SipHandler
import me.phh.sip.randomBytes
import me.phh.sip.toHex
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors


private val callControlExecutor = Executors.newSingleThreadExecutor { r -> Thread(r, "phh-call-ctl") }
private fun offMain(block: () -> Unit) { callControlExecutor.execute(block) }

// frameworks/base/telephony/java/android/telephony/ims/feature/MmTelFeature.java
// We extend it through java once because kotlin cannot override
// changeEnabledCapabilities that has a protected (CapabilityCallbackProxy)
// argument. See this stackoverflow link for why we cannot do it directly:
// https://stackoverflow.com/questions/49284094/inheritance-from-java-class-with-a-public-method-accepting-a-protected-class-in/49287402#49287402
class PhhMmTelFeature(val slotId: Int) : PhhMmTelFeatureProtected(slotId) {
    companion object {
        private const val TAG = "PHH MmTelFeature"
    }

    val imsSms = PhhImsSms(slotId)
    lateinit var sipHandler: SipHandler
    private val callEndListeners =
        ConcurrentHashMap<String, (ImsReasonInfo, Boolean) -> Unit>()

    override fun createCallProfile(callSessionType: Int, callType: Int): ImsCallProfile {
        Rlog.d(TAG, "$slotId createCallProfile $callSessionType $callType")
        // check why not called
        // figure out RilHolder.INSTANCE.getRadios(mSlotId).setImsCfg ? Probably only required
        // if we leave ims to the radio...
        return ImsCallProfile(callSessionType, callType)
    }
    override fun createCallSession(profile: ImsCallProfile): ImsCallSessionImplBase {
        Rlog.d(TAG, "$slotId createCallSession")
        return object: ImsCallSessionImplBase() {
            private val mCallId = randomBytes(12).toHex()
            @Volatile private var mListener: ImsCallSessionListener? = null
            @Volatile private var mState = State.IDLE

            override fun getCallId(): String = mCallId
            override fun getCallProfile(): ImsCallProfile = profile
            override fun getState(): Int = mState
            override fun isInCall(): Boolean = mState == State.ESTABLISHED

            override fun close() {
                Rlog.d(TAG, "Closing call")
            }

            @Synchronized
            override fun start(callee: String, profile: ImsCallProfile) {
                if (mState != State.IDLE) return
                Rlog.d(TAG, "Starting call with $callee profile $profile")
                mState = State.INITIATED
                callEndListeners[mCallId] = { reason, failed ->
                    synchronized(this) {
                        val initiating = mState != State.ESTABLISHED && failed
                        mState = State.TERMINATED
                        if (initiating) {
                            mListener?.callSessionInitiatingFailed(reason)
                        } else {
                            Rlog.d(TAG, "callSessionTerminated call-id=$mCallId listener=${mListener != null}")
                            mListener?.callSessionTerminated(reason)
                        }
                    }
                }
                sipHandler.call(callee, mCallId) { status ->
                    synchronized(this) {
                        when {
                            mState == State.TERMINATING || mState == State.TERMINATED -> Unit
                            status in 200..299 && mState != State.ESTABLISHED -> {
                                mState = State.ESTABLISHED
                                mListener?.callSessionInitiated(profile)
                            }
                            status in 180..183 && mState == State.INITIATED -> {
                                mState = State.ESTABLISHING
                                mListener?.callSessionProgressing(profile.mMediaProfile)
                            }
                        }
                    }
                }
            }

            override fun setListener(listener: ImsCallSessionListener) {
                Rlog.d(TAG, "Setting CallListener to $listener")
                mListener = listener
            }

            @Synchronized
            override fun terminate(reason: Int) {
                if (mState == State.IDLE || mState == State.TERMINATING || mState == State.TERMINATED) return
                Rlog.d(TAG, "Terminating call with reason $reason")
                mState = State.TERMINATING
                offMain { sipHandler.terminateCall(mCallId) }
            }
        }
    }

    fun getInstance(slotId: Int): PhhMmTelFeature {
        Rlog.d(TAG, "$slotId getInstance")
        return PhhMmTelFeature(slotId)
    }

    override fun getFeatureState(): Int {
        Rlog.d(TAG, "$slotId getFeatureState")
        // always ready for now... Also STATE_INITIALIZING, STATE_UNAVAILABLE
        return ImsFeature.STATE_READY
    }

    override fun getMultiEndpoint(): ImsMultiEndpointImplBase {
        Rlog.d(TAG, "$slotId getMultiEndpoint")
        return ImsMultiEndpointImplBase()
    }

    override fun getSmsImplementation(): ImsSmsImplBase {
        Rlog.d(TAG, "$slotId getSmsImplementation")
        return imsSms
    }

    override fun getUt(): ImsUtImplBase {
        Rlog.d(TAG, "$slotId getUt")
        return ImsUtImplBase()
    }

    override fun onFeatureReady() {
        Rlog.d(TAG, "$slotId onFeatureReady")
        if(this::sipHandler.isInitialized) return

        // call onRegistering first then
        // register SIP here and call onRegistered after .. register.
        val imsService = PhhImsService.Companion.instance!!
        sipHandler = SipHandler(imsService)
        sipHandler.imsFailureCallback = { imsService.getRegistration(slotId).onDeregistered(null) }
        sipHandler.imsReadyCallback = {
            imsService.getRegistration(slotId).onRegistered(REGISTRATION_TECH_LTE)
        }
        imsSms.sipHandler = sipHandler
        sipHandler.onSmsReceived = imsSms::onSmsReceived
        sipHandler.onSmsStatusReportReceived = imsSms::onSmsStatusReportReceived

        sipHandler.onIncomingCall = { handle: Object, from: String, extras: Map<String, String> -> 
            val callProfile = ImsCallProfile(ImsCallProfile.SERVICE_TYPE_NORMAL, ImsCallProfile.CALL_TYPE_VOICE,
                Bundle(),
                ImsStreamMediaProfile(
                    ImsStreamMediaProfile.AUDIO_QUALITY_EVS_FB,
                    ImsStreamMediaProfile.DIRECTION_SEND_RECEIVE,
                    ImsStreamMediaProfile.VIDEO_QUALITY_NONE,
                    ImsStreamMediaProfile.DIRECTION_INACTIVE,
                    ImsStreamMediaProfile.RTT_MODE_DISABLED,
                ))

            callProfile.setCallExtra(ImsCallProfile.EXTRA_OI, from)
            callProfile.setCallExtra(ImsCallProfile.EXTRA_DISPLAY_TEXT, from)
            val callId = extras.getValue("call-id")
            val session = object: ImsCallSessionImplBase() {
                @Volatile private var callListener: ImsCallSessionListener? = null
                @Volatile private var mState = State.IDLE

                @Synchronized
                fun ended(reason: ImsReasonInfo) {
                    mState = State.TERMINATED
                    Rlog.d(TAG, "callSessionTerminated call-id=$callId listener=${callListener != null}")
                    callListener?.callSessionTerminated(reason)
                }
                override fun getCallProfile(): ImsCallProfile {
                    return callProfile
                }
                override fun setListener(listener: ImsCallSessionListener) {
                    Rlog.d(TAG, "Setting CallListener to $listener")
                    callListener = listener
                }

                override fun getCallId(): String {
                    return callId
                }

                override fun getLocalCallProfile(): ImsCallProfile {
                    return callProfile
                }
                override fun getRemoteCallProfile(): ImsCallProfile {
                    return callProfile
                }
                override fun getProperty(name: String): String {
                    Rlog.d(TAG, "ImsCallSession.getProperty " + name)
                    return ""
                }

                override fun getState(): Int {
                    return mState
                }

                override fun start(callee: String, profile: ImsCallProfile) {
                    Rlog.d(TAG, "Starting call with $callee")
                }

                @Synchronized
                override fun accept(callType: Int, profile: ImsStreamMediaProfile) {
                    if (mState != State.IDLE) return
                    Rlog.d(TAG, "Accepting call with profile $profile")
                    offMain { sipHandler.acceptCall(callId) }
                    mState = State.ESTABLISHED
                    callListener?.callSessionInitiated(callProfile)
                }

                override fun deflect(deflectNumber: String?) {
                    Rlog.d(TAG, "Deflecting call to $deflectNumber")
                }

                @Synchronized
                override fun reject(reason: Int) {
                    if (mState != State.IDLE) return
                    mState = State.TERMINATING
                    offMain { sipHandler.rejectCall(callId) }
                    Rlog.d(TAG, "Rejecting call $reason")
                }

                @Synchronized
                override fun terminate(reason: Int) {
                    if (mState == State.TERMINATING || mState == State.TERMINATED) return
                    mState = State.TERMINATING
                    offMain { sipHandler.terminateCall(callId) }
                    Rlog.d(TAG, "Terminating call")
                }

            }
            callEndListeners[callId] = { reason, _ -> session.ended(reason) }
            notifyIncomingCall(session, Bundle())
        }
        sipHandler.onCancelledCall = { callId, local, statusCode, message ->
            Rlog.d(TAG, "Cancelling call")
            val reasonCode = when {
                statusCode == 486 || statusCode == 600 -> ImsReasonInfo.CODE_SIP_BUSY
                statusCode != null -> ImsReasonInfo.CODE_NETWORK_REJECT
                local -> ImsReasonInfo.CODE_USER_TERMINATED
                else -> ImsReasonInfo.CODE_USER_TERMINATED_BY_REMOTE
            }
            callEndListeners.remove(callId)?.invoke(
                ImsReasonInfo(reasonCode, statusCode ?: 0, message),
                statusCode != null,
            )
        }

        imsService.getRegistration(slotId).onRegistering(REGISTRATION_TECH_LTE)
        sipHandler.getVolteNetwork()
    }

    override fun onFeatureRemoved() {
        Rlog.d(TAG, "$slotId onFeatureRemoved")
    }

    // ints are @MmTelCapabilities.MmTelCapability and @ImsRegistrationImplBase.ImsRegistrationTech
    override fun queryCapabilityConfiguration(capability: Int, radioTech: Int): Boolean {
        Rlog.d(TAG, "$slotId queryCapabilityConfiguration $capability $radioTech")
        return capability == MmTelCapabilities.CAPABILITY_TYPE_SMS || capability == MmTelCapabilities.CAPABILITY_TYPE_VOICE
    }

    override fun setUiTtyMode(mode: Int, onCompleteMessage: Message?) {
        Rlog.d(TAG, "$slotId setUiTtyMode $onCompleteMessage")
    }

    override fun shouldProcessCall(numbers: Array<out String>): Int {
        Rlog.d(TAG, "Should process call? ${numbers.toList()}")
        return PROCESS_CALL_IMS
    }
}
