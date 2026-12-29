package com.genymobile.scrcpy.audio;

import com.genymobile.scrcpy.AndroidVersions;
import com.genymobile.scrcpy.FakeContext;
import com.genymobile.scrcpy.util.Ln;

import android.annotation.SuppressLint;
import android.annotation.TargetApi;
import android.content.Context;
import android.content.pm.PackageManager;
import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioManager;
import android.media.AudioRecord;
import android.media.MediaCodec;
import android.os.Build;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class AudioPlaybackCapture implements AudioCapture {

    private static final String FILTER_FILE = "/data/local/tmp/rapscrcpy_audio_uid";
    private static final Pattern DISPLAY_PATTERN = Pattern.compile("Display #(\\d+)");
    private static final Pattern PKG_PATTERN = Pattern.compile("([a-zA-Z][a-zA-Z0-9_]*(?:\\.[a-zA-Z0-9_]+)+)/");

    private final boolean keepPlayingOnDevice;
    private final Object lock = new Object();

    private volatile AudioRecord recorder;
    private volatile Object activeAudioPolicy;
    private volatile AudioRecordReader reader;
    private volatile boolean stopped;

    private Thread autoFilterThread;
    private Set<Integer> lastAppliedExcluded = Collections.emptySet();

    public AudioPlaybackCapture(boolean keepPlayingOnDevice) {
        this.keepPlayingOnDevice = keepPlayingOnDevice;
    }

    private String readFilterSpec() {
        File filterFile = new File(FILTER_FILE);
        if (!filterFile.exists() || !filterFile.canRead()) {
            return "";
        }
        try (FileInputStream fis = new FileInputStream(filterFile)) {
            byte[] buf = new byte[(int) Math.min(filterFile.length(), 256)];
            int n = fis.read(buf);
            if (n > 0) {
                return new String(buf, 0, n, StandardCharsets.UTF_8).trim();
            }
        } catch (Exception e) {
            Ln.w("RapScrcpy audio filter read error: " + e.getMessage());
        }
        return "";
    }

    private Set<Integer> queryMainOnlyUids() {
        Set<String> mainPkgs = new HashSet<>();
        Set<String> dexPkgs = new HashSet<>();
        Process proc = null;
        try {
            proc = new ProcessBuilder("dumpsys", "activity", "activities").redirectErrorStream(true).start();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                int currentDisplay = -1;
                while ((line = br.readLine()) != null) {
                    Matcher dm = DISPLAY_PATTERN.matcher(line);
                    if (dm.find() && line.trim().startsWith("Display #")) {
                        currentDisplay = Integer.parseInt(dm.group(1));
                        continue;
                    }
                    if (currentDisplay >= 0 && (line.contains("ActivityRecord{") || line.contains("mResumedActivity") || line.contains("topResumedActivity") || line.contains("realActivity="))) {
                        Matcher pm = PKG_PATTERN.matcher(line);
                        if (pm.find()) {
                            String pkg = pm.group(1);
                            if (currentDisplay == 0) {
                                mainPkgs.add(pkg);
                            } else {
                                dexPkgs.add(pkg);
                            }
                        }
                    }
                }
            }
        } catch (Exception e) {
            Ln.w("R4x auto:dex dumpsys error: " + e.getMessage());
        } finally {
            if (proc != null) {
                proc.destroy();
            }
        }

        mainPkgs.removeAll(dexPkgs);
        Set<Integer> excludedUids = new TreeSet<>();
        PackageManager pm = FakeContext.get().getPackageManager();
        for (String pkg : mainPkgs) {
            // Skip launchers/systemui so system audio is untouched unless it's a real user app
            if (pkg.contains("launcher") || pkg.equals("com.android.systemui") || pkg.equals("id.raxixi.r4xpad")) {
                continue;
            }
            try {
                int uid = pm.getApplicationInfo(pkg, 0).uid;
                if (uid >= 10000) {
                    excludedUids.add(uid);
                }
            } catch (Exception ignored) {
            }
        }
        return excludedUids;
    }

    @SuppressLint("PrivateApi")
    private Object[] createAudioRecordAndPolicy(String mode, Set<Integer> uids) throws AudioCaptureException {
        try {
            Class<?> audioMixingRuleClass = Class.forName("android.media.audiopolicy.AudioMixingRule");
            Class<?> audioMixingRuleBuilderClass = Class.forName("android.media.audiopolicy.AudioMixingRule$Builder");

            Object audioMixingRuleBuilder = audioMixingRuleBuilderClass.getConstructor().newInstance();

            int ruleMatchAttributeUsage = audioMixingRuleClass.getField("RULE_MATCH_ATTRIBUTE_USAGE").getInt(null);
            Method addRuleMethod = audioMixingRuleBuilderClass.getMethod("addRule", AudioAttributes.class, int.class);
            AudioAttributes mediaAttr = new AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_MEDIA).build();
            addRuleMethod.invoke(audioMixingRuleBuilder, mediaAttr, ruleMatchAttributeUsage);

            if (!uids.isEmpty() && ("match".equals(mode) || "exclude".equals(mode))) {
                try {
                    String fieldName = "match".equals(mode) ? "RULE_MATCH_UID" : "RULE_EXCLUDE_UID";
                    int ruleUidConstant = audioMixingRuleClass.getField(fieldName).getInt(null);
                    Method addMixRuleMethod = audioMixingRuleBuilderClass.getMethod("addMixRule", int.class, Object.class);
                    for (int uidVal : uids) {
                        addMixRuleMethod.invoke(audioMixingRuleBuilder, ruleUidConstant, Integer.valueOf(uidVal));
                        Ln.i("R4x audio filter: " + fieldName + "=" + uidVal);
                    }
                } catch (Exception filterErr) {
                    Ln.w("R4x audio UID filter skipped: " + filterErr.getMessage());
                }
            }

            Method voiceCommunicationCaptureAllowedMethod = audioMixingRuleBuilderClass.getMethod("voiceCommunicationCaptureAllowed", boolean.class);
            voiceCommunicationCaptureAllowedMethod.invoke(audioMixingRuleBuilder, true);

            Object audioMixingRule = audioMixingRuleBuilderClass.getMethod("build").invoke(audioMixingRuleBuilder);

            Class<?> audioMixClass = Class.forName("android.media.audiopolicy.AudioMix");
            Class<?> audioMixBuilderClass = Class.forName("android.media.audiopolicy.AudioMix$Builder");

            Object audioMixBuilder = audioMixBuilderClass.getConstructor(audioMixingRuleClass).newInstance(audioMixingRule);
            Method setFormat = audioMixBuilder.getClass().getMethod("setFormat", AudioFormat.class);
            setFormat.invoke(audioMixBuilder, AudioConfig.createAudioFormat());

            String routeFlagName = keepPlayingOnDevice ? "ROUTE_FLAG_LOOP_BACK_RENDER" : "ROUTE_FLAG_LOOP_BACK";
            int routeFlags = audioMixClass.getField(routeFlagName).getInt(null);
            Method setRouteFlags = audioMixBuilder.getClass().getMethod("setRouteFlags", int.class);
            setRouteFlags.invoke(audioMixBuilder, routeFlags);

            Object audioMix = audioMixBuilderClass.getMethod("build").invoke(audioMixBuilder);

            Class<?> audioPolicyClass = Class.forName("android.media.audiopolicy.AudioPolicy");
            Class<?> audioPolicyBuilderClass = Class.forName("android.media.audiopolicy.AudioPolicy$Builder");

            Object audioPolicyBuilder = audioPolicyBuilderClass.getConstructor(Context.class).newInstance(FakeContext.get());
            Method addMixMethod = audioPolicyBuilderClass.getMethod("addMix", audioMixClass);
            addMixMethod.invoke(audioPolicyBuilder, audioMix);

            Object audioPolicy = audioPolicyBuilderClass.getMethod("build").invoke(audioPolicyBuilder);

            Method registerAudioPolicyStaticMethod = AudioManager.class.getDeclaredMethod("registerAudioPolicyStatic", audioPolicyClass);
            registerAudioPolicyStaticMethod.setAccessible(true);
            int result = (int) registerAudioPolicyStaticMethod.invoke(null, audioPolicy);
            if (result != 0) {
                throw new RuntimeException("registerAudioPolicy() returned " + result);
            }

            Method createAudioRecordSinkClass = audioPolicyClass.getMethod("createAudioRecordSink", audioMixClass);
            AudioRecord record = (AudioRecord) createAudioRecordSinkClass.invoke(audioPolicy, audioMix);
            return new Object[]{record, audioPolicy};
        } catch (Exception e) {
            Ln.e("Could not capture audio playback", e);
            throw new AudioCaptureException();
        }
    }

    private void releasePolicyQuietly(Object policy) {
        if (policy == null) {
            return;
        }
        try {
            Class<?> audioPolicyClass = Class.forName("android.media.audiopolicy.AudioPolicy");
            Method unregisterMethod = AudioManager.class.getDeclaredMethod("unregisterAudioPolicyAsyncStatic", audioPolicyClass);
            unregisterMethod.setAccessible(true);
            unregisterMethod.invoke(null, policy);
        } catch (Exception e) {
            try {
                Class<?> audioPolicyClass = Class.forName("android.media.audiopolicy.AudioPolicy");
                Method unregisterMethod = AudioManager.class.getDeclaredMethod("unregisterAudioPolicy", audioPolicyClass);
                unregisterMethod.setAccessible(true);
                unregisterMethod.invoke(null, policy);
            } catch (Exception ignored) {
            }
        }
    }

    private void applyFilter(String mode, Set<Integer> uids) throws AudioCaptureException {
        Object[] created = createAudioRecordAndPolicy(mode, uids);
        AudioRecord newRec = (AudioRecord) created[0];
        Object newPolicy = created[1];
        newRec.startRecording();
        AudioRecordReader newReader = new AudioRecordReader(newRec);

        AudioRecord oldRec;
        Object oldPolicy;
        synchronized (lock) {
            oldRec = recorder;
            oldPolicy = activeAudioPolicy;
            recorder = newRec;
            activeAudioPolicy = newPolicy;
            reader = newReader;
        }
        if (oldRec != null) {
            try {
                oldRec.release();
            } catch (Exception ignored) {
            }
        }
        releasePolicyQuietly(oldPolicy);
    }

    private void startAutoDexMonitor() {
        autoFilterThread = new Thread(() -> {
            while (!stopped) {
                try {
                    Thread.sleep(1800);
                    if (stopped) break;
                    Set<Integer> next = queryMainOnlyUids();
                    if (!next.equals(lastAppliedExcluded)) {
                        Ln.i("R4x auto:dex update excluded UIDs: " + next);
                        applyFilter("exclude", next);
                        lastAppliedExcluded = next;
                    }
                } catch (InterruptedException ie) {
                    break;
                } catch (Exception e) {
                    Ln.w("R4x auto:dex poll skipped: " + e.getMessage());
                }
            }
        }, "r4x-auto-dex-audio");
        autoFilterThread.setDaemon(true);
        autoFilterThread.start();
    }

    @Override
    public void checkCompatibility() throws AudioCaptureException {
        if (Build.VERSION.SDK_INT < AndroidVersions.API_33_ANDROID_13) {
            Ln.w("Audio disabled: audio playback capture source not supported before Android 13");
            throw new AudioCaptureException();
        }
    }

    @Override
    public void start() throws AudioCaptureException {
        stopped = false;
        String spec = readFilterSpec();
        if ("auto:dex".equalsIgnoreCase(spec)) {
            Set<Integer> initial = queryMainOnlyUids();
            lastAppliedExcluded = initial;
            Ln.i("R4x auto:dex enabled, initial excluded UIDs: " + initial);
            applyFilter("exclude", initial);
            startAutoDexMonitor();
        } else if (spec.startsWith("match:") || spec.startsWith("exclude:")) {
            String mode = spec.startsWith("match:") ? "match" : "exclude";
            String raw = spec.substring(mode.length() + 1).trim();
            Set<Integer> uids = new TreeSet<>();
            for (String part : raw.split(",")) {
                String t = part.trim();
                if (!t.isEmpty()) {
                    try {
                        int uidVal = Integer.parseInt(t);
                        if (uidVal >= 10000) {
                            uids.add(uidVal);
                        }
                    } catch (NumberFormatException ignored) {
                    }
                }
            }
            applyFilter(mode, uids);
        } else {
            applyFilter("", Collections.emptySet());
        }
    }

    @Override
    public void stop() {
        stopped = true;
        if (autoFilterThread != null) {
            autoFilterThread.interrupt();
            autoFilterThread = null;
        }
        AudioRecord oldRec;
        Object oldPolicy;
        synchronized (lock) {
            oldRec = recorder;
            oldPolicy = activeAudioPolicy;
            recorder = null;
            activeAudioPolicy = null;
            reader = null;
        }
        if (oldRec != null) {
            oldRec.release();
        }
        releasePolicyQuietly(oldPolicy);
    }

    @Override
    @TargetApi(AndroidVersions.API_24_ANDROID_7_0)
    public int read(ByteBuffer outDirectBuffer, MediaCodec.BufferInfo outBufferInfo) {
        AudioRecordReader r = reader;
        if (r == null) {
            try {
                Thread.sleep(10);
            } catch (InterruptedException ignored) {
            }
            return 0;
        }
        return r.read(outDirectBuffer, outBufferInfo);
    }
}
