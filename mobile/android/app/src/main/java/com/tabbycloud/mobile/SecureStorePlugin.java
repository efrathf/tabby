package com.tabbycloud.mobile;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import androidx.annotation.NonNull;
import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.FragmentActivity;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Secrets in the Android Keystore.
 *
 * - plain entries (login token): AES-GCM with a hardware-backed key that never
 *   leaves the Keystore; readable while the app runs.
 * - biometric entries (vault key): AES-GCM with a key that the Keystore only
 *   releases after a successful strong biometric for that one operation, and
 *   that is destroyed when a new fingerprint is enrolled.
 *
 * Errors start with a code: BIOMETRIC_CANCELLED, BIOMETRIC_INVALIDATED,
 * BIOMETRIC_UNAVAILABLE, BIOMETRIC_ERROR, STORE_ERROR.
 */
@CapacitorPlugin(name = "SecureStore")
public class SecureStorePlugin extends Plugin {
    private static final String PREFS = "tm_secure_store";
    private static final String KEYSTORE = "AndroidKeyStore";
    private static final String PLAIN_ALIAS = "tm_plain_v1";
    private static final String BIO_ALIAS = "tm_biometric_v1";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int AUTHENTICATORS = BiometricManager.Authenticators.BIOMETRIC_STRONG;

    private SharedPreferences prefs() {
        return getContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private static String entryName(String key, boolean biometric) {
        return (biometric ? "b:" : "p:") + key;
    }

    private SecretKey getOrCreateKey(String alias, boolean biometric) throws Exception {
        KeyStore ks = KeyStore.getInstance(KEYSTORE);
        ks.load(null);
        if (ks.containsAlias(alias)) {
            return (SecretKey) ks.getKey(alias, null);
        }
        KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(alias,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256);
        if (biometric) {
            spec.setUserAuthenticationRequired(true);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                spec.setInvalidatedByBiometricEnrollment(true);
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
            } else {
                spec.setUserAuthenticationValidityDurationSeconds(-1);
            }
        }
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE);
        generator.init(spec.build());
        return generator.generateKey();
    }

    private void deleteKey(String alias) {
        try {
            KeyStore ks = KeyStore.getInstance(KEYSTORE);
            ks.load(null);
            ks.deleteEntry(alias);
        } catch (Exception ignored) {
            // nothing to delete
        }
    }

    private static String pack(byte[] iv, byte[] ct) {
        return Base64.encodeToString(iv, Base64.NO_WRAP) + ":" + Base64.encodeToString(ct, Base64.NO_WRAP);
    }

    // ---- API ----

    @PluginMethod
    public void isBiometricAvailable(PluginCall call) {
        int status = BiometricManager.from(getContext()).canAuthenticate(AUTHENTICATORS);
        JSObject result = new JSObject();
        result.put("available", status == BiometricManager.BIOMETRIC_SUCCESS);
        result.put("enrolled", status != BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED);
        call.resolve(result);
    }

    @PluginMethod
    public void has(PluginCall call) {
        String key = call.getString("key", "");
        boolean biometric = Boolean.TRUE.equals(call.getBoolean("biometric", false));
        JSObject result = new JSObject();
        result.put("exists", prefs().contains(entryName(key, biometric)));
        call.resolve(result);
    }

    @PluginMethod
    public void remove(PluginCall call) {
        String key = call.getString("key", "");
        prefs().edit().remove(entryName(key, false)).remove(entryName(key, true)).apply();
        call.resolve();
    }

    @PluginMethod
    public void set(PluginCall call) {
        String key = call.getString("key");
        String value = call.getString("value");
        boolean biometric = Boolean.TRUE.equals(call.getBoolean("biometric", false));
        if (key == null || value == null) {
            call.reject("STORE_ERROR\nmissing key or value");
            return;
        }
        byte[] plaintext = value.getBytes(StandardCharsets.UTF_8);
        if (!biometric) {
            try {
                Cipher cipher = Cipher.getInstance(TRANSFORMATION);
                cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey(PLAIN_ALIAS, false));
                byte[] ct = cipher.doFinal(plaintext);
                prefs().edit().putString(entryName(key, false), pack(cipher.getIV(), ct)).apply();
                call.resolve();
            } catch (Exception e) {
                call.reject("STORE_ERROR\n" + e.getMessage());
            }
            return;
        }
        Cipher cipher;
        try {
            cipher = initBiometricCipher(Cipher.ENCRYPT_MODE, null);
        } catch (Exception e) {
            call.reject("BIOMETRIC_UNAVAILABLE\n" + e.getMessage());
            return;
        }
        authenticate(call, cipher, call.getString("title", "Turn on fingerprint unlock"), authed -> {
            byte[] ct = authed.doFinal(plaintext);
            prefs().edit().putString(entryName(key, true), pack(authed.getIV(), ct)).apply();
            call.resolve();
        });
    }

    @PluginMethod
    public void get(PluginCall call) {
        String key = call.getString("key", "");
        boolean biometric = Boolean.TRUE.equals(call.getBoolean("biometric", false));
        String stored = prefs().getString(entryName(key, biometric), null);
        if (stored == null || !stored.contains(":")) {
            JSObject empty = new JSObject();
            empty.put("value", null);
            call.resolve(empty);
            return;
        }
        String[] parts = stored.split(":", 2);
        byte[] iv = Base64.decode(parts[0], Base64.NO_WRAP);
        byte[] ct = Base64.decode(parts[1], Base64.NO_WRAP);
        if (!biometric) {
            try {
                Cipher cipher = Cipher.getInstance(TRANSFORMATION);
                cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(PLAIN_ALIAS, false), new GCMParameterSpec(128, iv));
                JSObject result = new JSObject();
                result.put("value", new String(cipher.doFinal(ct), StandardCharsets.UTF_8));
                call.resolve(result);
            } catch (Exception e) {
                // e.g. restored from a backup onto another device: the key is gone
                prefs().edit().remove(entryName(key, false)).apply();
                JSObject empty = new JSObject();
                empty.put("value", null);
                call.resolve(empty);
            }
            return;
        }
        Cipher cipher;
        try {
            cipher = initBiometricCipher(Cipher.DECRYPT_MODE, iv);
        } catch (KeyPermanentlyInvalidatedException e) {
            // a fingerprint was added or removed: the vault key must be re-enabled
            deleteKey(BIO_ALIAS);
            prefs().edit().remove(entryName(key, true)).apply();
            call.reject("BIOMETRIC_INVALIDATED\nfingerprints changed");
            return;
        } catch (Exception e) {
            call.reject("BIOMETRIC_UNAVAILABLE\n" + e.getMessage());
            return;
        }
        authenticate(call, cipher, call.getString("title", "Unlock Tabby"), authed -> {
            JSObject result = new JSObject();
            result.put("value", new String(authed.doFinal(ct), StandardCharsets.UTF_8));
            call.resolve(result);
        });
    }

    // ---- biometric plumbing ----

    private Cipher initBiometricCipher(int mode, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        try {
            SecretKey key = getOrCreateKey(BIO_ALIAS, true);
            if (iv == null) {
                cipher.init(mode, key);
            } else {
                cipher.init(mode, key, new GCMParameterSpec(128, iv));
            }
        } catch (KeyPermanentlyInvalidatedException e) {
            if (iv != null) {
                throw e;
            }
            // enabling again after fingerprints changed: start with a fresh key
            deleteKey(BIO_ALIAS);
            cipher.init(mode, getOrCreateKey(BIO_ALIAS, true));
        }
        return cipher;
    }

    private interface AuthedAction {
        void run(Cipher cipher) throws Exception;
    }

    private void authenticate(PluginCall call, Cipher cipher, String title, AuthedAction action) {
        FragmentActivity activity = getActivity();
        activity.runOnUiThread(() -> {
            BiometricPrompt prompt = new BiometricPrompt(activity, ContextCompat.getMainExecutor(activity),
                    new BiometricPrompt.AuthenticationCallback() {
                        @Override
                        public void onAuthenticationSucceeded(@NonNull BiometricPrompt.AuthenticationResult result) {
                            try {
                                BiometricPrompt.CryptoObject crypto = result.getCryptoObject();
                                if (crypto == null || crypto.getCipher() == null) {
                                    call.reject("BIOMETRIC_ERROR\nno crypto object");
                                    return;
                                }
                                action.run(crypto.getCipher());
                            } catch (Exception e) {
                                call.reject("BIOMETRIC_ERROR\n" + e.getMessage());
                            }
                        }

                        @Override
                        public void onAuthenticationError(int code, @NonNull CharSequence message) {
                            boolean cancelled = code == BiometricPrompt.ERROR_NEGATIVE_BUTTON
                                    || code == BiometricPrompt.ERROR_USER_CANCELED
                                    || code == BiometricPrompt.ERROR_CANCELED;
                            call.reject((cancelled ? "BIOMETRIC_CANCELLED\n" : "BIOMETRIC_ERROR\n") + message);
                        }
                    });
            BiometricPrompt.PromptInfo info = new BiometricPrompt.PromptInfo.Builder()
                    .setTitle(title)
                    .setSubtitle("Tabby")
                    .setNegativeButtonText("Use passphrase")
                    .setAllowedAuthenticators(AUTHENTICATORS)
                    .setConfirmationRequired(false)
                    .build();
            prompt.authenticate(info, new BiometricPrompt.CryptoObject(cipher));
        });
    }
}
