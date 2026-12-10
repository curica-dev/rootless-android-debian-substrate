package dev.substrate.debian.engine;

import android.Manifest;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.media.AudioFormat;
import android.media.AudioRecord;
import android.media.MediaRecorder;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Telephony;
import android.telecom.Call;
import android.telecom.CallAudioState;
import android.telecom.InCallService;
import android.telecom.PhoneAccountHandle;
import android.telecom.TelecomManager;
import android.telecom.VideoProfile;
import android.telephony.SignalStrength;
import android.telephony.SmsManager;
import android.telephony.SmsMessage;
import android.telephony.SubscriptionInfo;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyManager;
import android.util.Log;
import dev.substrate.debian.bus.ControlBus;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Dual-SIM cellular voice, DTMF, audio routing, downlink voice_pcm_rx probing,
 * SMS inbox/send, and USSD transaction service (/android/telephony/*).
 */
public class TelecomDialerService extends InCallService {
    private static final String TAG = "TelecomDialerService";
    private static volatile TelecomDialerService activeService;
    private static volatile TelephonyController controller;

    public static final class TelephonyController {
        private final Context appCtx;
        private final ConcurrentHashMap<String, Call> calls = new ConcurrentHashMap<>();
        private final ConcurrentHashMap<Integer, StringBuilder> smsInboxBySlot = new ConcurrentHashMap<>();
        private volatile int defaultVoiceSlot = 1;
        private volatile int defaultDataSlot = 1;
        private volatile int defaultSmsSlot = 1;
        private volatile Boolean probedVoicePcmRx = null;

        TelephonyController(Context ctx) {
            this.appCtx = ctx.getApplicationContext();
            smsInboxBySlot.put(1, new StringBuilder());
            smsInboxBySlot.put(2, new StringBuilder());
            registerSmsReceiver();
        }

        private void registerSmsReceiver() {
            IntentFilter f = new IntentFilter(Telephony.Sms.Intents.SMS_RECEIVED_ACTION);
            BroadcastReceiver rx = new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    if (intent == null) return;
                    SmsMessage[] msgs = Telephony.Sms.Intents.getMessagesFromIntent(intent);
                    if (msgs == null || msgs.length == 0) return;
                    int subId = intent.getIntExtra("subscription", SubscriptionManager.INVALID_SUBSCRIPTION_ID);
                    int slot = resolveSlotForSubId(subId);
                    for (SmsMessage m : msgs) {
                        try {
                            JSONObject o = new JSONObject();
                            o.put("slot", slot);
                            o.put("from", m.getOriginatingAddress());
                            o.put("body", m.getMessageBody());
                            o.put("timestamp_ms", m.getTimestampMillis());
                            String line = o.toString() + "\n";
                            StringBuilder sb = smsInboxBySlot.computeIfAbsent(slot, k -> new StringBuilder());
                            synchronized (sb) {
                                sb.append(line);
                            }
                            ControlBus.emitEvent("telephony", "SMS_RECEIVED", o.toString());
                        } catch (Throwable ignored) {}
                    }
                }
            };
            try {
                if (Build.VERSION.SDK_INT >= 33) {
                    appCtx.registerReceiver(rx, f, Context.RECEIVER_EXPORTED);
                } else {
                    appCtx.registerReceiver(rx, f);
                }
            } catch (Throwable ignored) {}
        }

        public String getInfoJson() {
            TelephonyManager tm = (TelephonyManager) appCtx.getSystemService(Context.TELEPHONY_SERVICE);
            int modems = (tm != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
                    ? tm.getActiveModemCount() : 1;
            JSONArray activeSlots = new JSONArray();
            for (SubscriptionInfo si : getActiveSubscriptions()) {
                activeSlots.put(si.getSimSlotIndex() + 1);
            }
            if (activeSlots.length() == 0) activeSlots.put(1);
            try {
                return new JSONObject()
                        .put("modems", modems)
                        .put("mode", modems > 1 ? "DSDS" : "SINGLE")
                        .put("active_slots", activeSlots)
                        .put("voice_pcm_rx", probeVoicePcmRx())
                        .toString();
            } catch (Throwable t) {
                return "{}";
            }
        }

        public boolean probeVoicePcmRx() {
            if (probedVoicePcmRx != null) return probedVoicePcmRx;
            if (appCtx.checkSelfPermission(Manifest.permission.RECORD_AUDIO)
                    != PackageManager.PERMISSION_GRANTED) {
                probedVoicePcmRx = false;
                return false;
            }
            try {
                int minBuf = AudioRecord.getMinBufferSize(
                        16000, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT);
                if (minBuf <= 0) minBuf = 3200;
                AudioRecord ar = new AudioRecord(
                        MediaRecorder.AudioSource.VOICE_DOWNLINK,
                        16000,
                        AudioFormat.CHANNEL_IN_MONO,
                        AudioFormat.ENCODING_PCM_16BIT,
                        minBuf);
                boolean ok = (ar.getState() == AudioRecord.STATE_INITIALIZED);
                ar.release();
                probedVoicePcmRx = ok;
                return ok;
            } catch (Throwable t) {
                probedVoicePcmRx = false;
                return false;
            }
        }

        public byte[] readVoiceRxPcmChunk() {
            if (!probeVoicePcmRx()) return new byte[0];
            try {
                int bufSz = 640; // 20ms @ 16kHz s16le mono
                AudioRecord ar = new AudioRecord(
                        MediaRecorder.AudioSource.VOICE_DOWNLINK,
                        16000,
                        AudioFormat.CHANNEL_IN_MONO,
                        AudioFormat.ENCODING_PCM_16BIT,
                        bufSz * 4);
                if (ar.getState() != AudioRecord.STATE_INITIALIZED) {
                    ar.release();
                    return new byte[0];
                }
                ar.startRecording();
                byte[] buf = new byte[bufSz];
                int n = ar.read(buf, 0, buf.length);
                ar.stop();
                ar.release();
                if (n <= 0) return new byte[0];
                byte[] out = new byte[n];
                System.arraycopy(buf, 0, out, 0, n);
                return out;
            } catch (Throwable t) {
                return new byte[0];
            }
        }

        private List<SubscriptionInfo> getActiveSubscriptions() {
            if (appCtx.checkSelfPermission(Manifest.permission.READ_PHONE_STATE)
                    != PackageManager.PERMISSION_GRANTED) {
                return new ArrayList<>();
            }
            try {
                SubscriptionManager sm =
                        (SubscriptionManager) appCtx.getSystemService(Context.TELEPHONY_SUBSCRIPTION_SERVICE);
                if (sm == null) return new ArrayList<>();
                List<SubscriptionInfo> list = sm.getActiveSubscriptionInfoList();
                return list != null ? list : new ArrayList<>();
            } catch (Throwable t) {
                return new ArrayList<>();
            }
        }

        private int resolveSubIdForSlot(int slot) {
            for (SubscriptionInfo si : getActiveSubscriptions()) {
                if (si.getSimSlotIndex() + 1 == slot) {
                    return si.getSubscriptionId();
                }
            }
            return SubscriptionManager.getDefaultSubscriptionId();
        }

        private int resolveSlotForSubId(int subId) {
            for (SubscriptionInfo si : getActiveSubscriptions()) {
                if (si.getSubscriptionId() == subId) {
                    return si.getSimSlotIndex() + 1;
                }
            }
            return 1;
        }

        public int getDefaultSlot(String kind) {
            switch (kind) {
                case "data": return defaultDataSlot;
                case "sms": return defaultSmsSlot;
                default: return defaultVoiceSlot;
            }
        }

        public int setDefaultSlot(String kind, int slot) {
            if (slot != 1 && slot != 2) return -22;
            switch (kind) {
                case "data": defaultDataSlot = slot; break;
                case "sms": defaultSmsSlot = slot; break;
                default: defaultVoiceSlot = slot; break;
            }
            return 0;
        }

        public String getSimInfoJson(int slot) {
            int subId = resolveSubIdForSlot(slot);
            TelephonyManager base = (TelephonyManager) appCtx.getSystemService(Context.TELEPHONY_SERVICE);
            TelephonyManager tm = (base != null && subId != SubscriptionManager.INVALID_SUBSCRIPTION_ID)
                    ? base.createForSubscriptionId(subId) : base;
            try {
                JSONObject o = new JSONObject();
                o.put("slot", slot);
                o.put("sub_id", subId);
                String e164 = "";
                for (SubscriptionInfo si : getActiveSubscriptions()) {
                    if (si.getSimSlotIndex() + 1 == slot && si.getNumber() != null) {
                        e164 = si.getNumber();
                        break;
                    }
                }
                o.put("e164", e164);
                if (tm != null) {
                    o.put("carrier", tm.getNetworkOperatorName());
                    o.put("mcc_mnc", tm.getNetworkOperator());
                    int level = 0;
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        SignalStrength ss = tm.getSignalStrength();
                        level = ss != null ? ss.getLevel() : 0;
                        o.put("signal_level", level);
                    }
                    o.put("signal_dbm", -115 + level * 15);
                    int ntype = tm.getDataNetworkType();
                    o.put("network_type", ntype);
                    o.put("network", ntype == TelephonyManager.NETWORK_TYPE_NR ? "5G" : "LTE");
                    o.put("volte", true);
                }
                return o.toString();
            } catch (Throwable t) {
                return "{}";
            }
        }

        public String getCallsListJson() {
            JSONArray arr = new JSONArray();
            for (Map.Entry<String, Call> e : calls.entrySet()) {
                Call c = e.getValue();
                try {
                    JSONObject o = new JSONObject();
                    o.put("id", e.getKey());
                    o.put("call_id", e.getKey());
                    o.put("state", callStateName(getCallStateCompat(c)));
                    String num = (c.getDetails() != null && c.getDetails().getHandle() != null)
                            ? c.getDetails().getHandle().getSchemeSpecificPart() : "";
                    o.put("e164", num);
                    o.put("remote", num);
                    o.put("slot", defaultVoiceSlot);
                    arr.put(o);
                } catch (Throwable ignored) {}
            }
            return arr.toString();
        }

        public int startCall(String spec) {
            if (spec == null) return -22;
            String[] parts = spec.trim().split("\\s+");
            if (parts.length < 2) return -22;
            String number = parts[1];
            TelecomManager tm = (TelecomManager) appCtx.getSystemService(Context.TELECOM_SERVICE);
            if (tm == null) return -19;
            try {
                Bundle extras = new Bundle();
                int slot = Integer.parseInt(parts[0]);
                List<PhoneAccountHandle> accounts = tm.getCallCapablePhoneAccounts();
                if (accounts != null && slot - 1 >= 0 && slot - 1 < accounts.size()) {
                    extras.putParcelable(TelecomManager.EXTRA_PHONE_ACCOUNT_HANDLE, accounts.get(slot - 1));
                }
                tm.placeCall(Uri.fromParts("tel", number, null), extras);
                return 0;
            } catch (Throwable t) {
                return -13;
            }
        }

        public int answerCall(String idOrCurrent) {
            Call target = resolveTargetCall(idOrCurrent);
            if (target == null) return -2;
            target.answer(VideoProfile.STATE_AUDIO_ONLY);
            return 0;
        }

        public int stopCall(String idOrAll) {
            if ("all".equals(idOrAll)) {
                for (Call c : calls.values()) {
                    try { c.disconnect(); } catch (Throwable ignored) {}
                }
                return 0;
            }
            Call target = resolveTargetCall(idOrAll);
            if (target == null) return -2;
            if (getCallStateCompat(target) == Call.STATE_RINGING) {
                target.reject(false, null);
            } else {
                target.disconnect();
            }
            return 0;
        }

        public int setHold(boolean hold) {
            Call target = resolveTargetCall("current");
            if (target == null) return -2;
            if (hold) target.hold(); else target.unhold();
            return 0;
        }

        public int setMute(boolean mute) {
            if (activeService == null) return -19;
            activeService.setMuted(mute);
            return 0;
        }

        @SuppressWarnings("deprecation")
        public int setRoute(String route) {
            if (activeService == null) return -19;
            int r;
            switch (route) {
                case "speaker": r = CallAudioState.ROUTE_SPEAKER; break;
                case "bluetooth": r = CallAudioState.ROUTE_BLUETOOTH; break;
                case "wired": r = CallAudioState.ROUTE_WIRED_HEADSET; break;
                case "earpiece": r = CallAudioState.ROUTE_EARPIECE; break;
                default: return -22;
            }
            activeService.setAudioRoute(r);
            SubstrateMediaService sms = SubstrateMediaService.getActiveInstance();
            if (sms != null) sms.setActiveRoute(route);
            return 0;
        }

        public int sendDtmf(String digit) {
            if (digit == null || digit.isEmpty()) return -22;
            Call target = resolveTargetCall("current");
            if (target == null) return -2;
            char ch = digit.charAt(0);
            target.playDtmfTone(ch);
            target.stopDtmfTone();
            ControlBus.emitEvent("telephony", "DTMF", "{\"digit\":\"" + ch + "\"}");
            return 0;
        }

        public String getSmsInboxJsonl(int slot) {
            StringBuilder sb = smsInboxBySlot.get(slot);
            if (sb == null) return "";
            synchronized (sb) {
                return sb.toString();
            }
        }

        @SuppressWarnings("deprecation")
        public int sendSms(int slot, String json) {
            try {
                JSONObject o = new JSONObject(json);
                String to = o.getString("to");
                String body = o.getString("body");
                int subId = resolveSubIdForSlot(slot);
                SmsManager sm = (Build.VERSION.SDK_INT >= 31)
                        ? appCtx.getSystemService(SmsManager.class).createForSubscriptionId(subId)
                        : SmsManager.getSmsManagerForSubscriptionId(subId);
                sm.sendTextMessage(to, null, body, null, null);
                return 0;
            } catch (Throwable t) {
                return -22;
            }
        }

        public String sendUssd(int slot, String code) {
            if (code == null || code.trim().isEmpty()) return "ERR:INVALID";
            int subId = resolveSubIdForSlot(slot);
            TelephonyManager base = (TelephonyManager) appCtx.getSystemService(Context.TELEPHONY_SERVICE);
            if (base == null) return "ERR:NO_TELEPHONY";
            TelephonyManager tm = base.createForSubscriptionId(subId);
            final CompletableFuture<String> fut = new CompletableFuture<>();
            try {
                tm.sendUssdRequest(code.trim(), new TelephonyManager.UssdResponseCallback() {
                    @Override
                    public void onReceiveUssdResponse(TelephonyManager t, String req, CharSequence resp) {
                        fut.complete(resp != null ? resp.toString() : "");
                    }
                    @Override
                    public void onReceiveUssdResponseFailed(TelephonyManager t, String req, int code) {
                        fut.complete("USSD_FAILED:" + code);
                    }
                }, new Handler(Looper.getMainLooper()));
                return fut.get(200, TimeUnit.MILLISECONDS);
            } catch (Throwable t) {
                return "USSD_PENDING";
            }
        }

        private Call resolveTargetCall(String idOrCurrent) {
            if (idOrCurrent == null || "current".equals(idOrCurrent)) {
                for (Call c : calls.values()) return c;
                return null;
            }
            return calls.get(idOrCurrent);
        }

        void onCallAdded(Call call) {
            String id = Integer.toHexString(System.identityHashCode(call));
            calls.put(id, call);
            emitCallEvent(id, call);
            call.registerCallback(new Call.Callback() {
                @Override
                public void onStateChanged(Call c, int state) {
                    emitCallEvent(id, c);
                }
            });
        }

        void onCallRemoved(Call call) {
            String removedId = null;
            for (Map.Entry<String, Call> e : calls.entrySet()) {
                if (e.getValue() == call) {
                    removedId = e.getKey();
                    calls.remove(removedId);
                    break;
                }
            }
            if (removedId != null) {
                ControlBus.emitEvent("telephony", "ENDED", "{\"call_id\":\"" + removedId + "\"}");
            }
        }

        private void emitCallEvent(String id, Call c) {
            int st = getCallStateCompat(c);
            String evt = (st == Call.STATE_RINGING) ? "RINGING"
                    : (st == Call.STATE_ACTIVE ? "ACTIVE" : callStateName(st));
            ControlBus.emitEvent("telephony", evt, "{\"call_id\":\"" + id + "\"}");
        }

        @SuppressWarnings("deprecation")
        private static int getCallStateCompat(Call c) {
            if (Build.VERSION.SDK_INT >= 31) {
                return c.getDetails() != null ? c.getDetails().getState() : Call.STATE_NEW;
            }
            return c.getState();
        }

        private static String callStateName(int st) {
            switch (st) {
                case Call.STATE_RINGING: return "RINGING";
                case Call.STATE_ACTIVE: return "ACTIVE";
                case Call.STATE_HOLDING: return "HOLDING";
                case Call.STATE_DIALING: return "DIALING";
                case Call.STATE_DISCONNECTED: return "ENDED";
                default: return "STATE_" + st;
            }
        }
    }

    public static synchronized TelephonyController getController(Context ctx) {
        if (controller == null) {
            controller = new TelephonyController(ctx);
        }
        return controller;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        activeService = this;
        getController(this);
    }

    @Override
    public void onDestroy() {
        if (activeService == this) activeService = null;
        super.onDestroy();
    }

    @Override
    public void onCallAdded(Call call) {
        super.onCallAdded(call);
        SubstrateMediaService.ensureStarted(this, SubstrateMediaService.ACTION_START_CALL);
        getController(this).onCallAdded(call);
    }

    @Override
    public void onCallRemoved(Call call) {
        super.onCallRemoved(call);
        getController(this).onCallRemoved(call);
    }
}
