package com.tabbycloud.mobile;

import android.util.Base64;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

import sshcore.Config;
import sshcore.Listener;
import sshcore.Session;
import sshcore.Sshcore;

/**
 * Thin bridge between the web UI and the shared Go SSH engine (sshcore.aar).
 * The TCP connection is opened by this device. Events: "data" {id, data(base64)}, "close" {id, reason}.
 */
@CapacitorPlugin(name = "Ssh")
public class SshPlugin extends Plugin {
    private static final class Entry {
        final Session session;
        // One writer thread per session keeps keystrokes in order without
        // letting a stalled server block the other sessions
        final ExecutorService writer = Executors.newSingleThreadExecutor();

        Entry(Session session) {
            this.session = session;
        }
    }

    private final Map<String, Entry> sessions = new ConcurrentHashMap<>();
    private final ExecutorService connector = Executors.newCachedThreadPool();

    @PluginMethod
    public void connect(PluginCall call) {
        final String id = call.getString("id");
        final String host = call.getString("host");
        if (id == null || host == null || sessions.containsKey(id)) {
            call.reject("CONNECT_FAILED\ninvalid session");
            return;
        }
        final Config config = Sshcore.newConfig();
        config.setHost(host);
        config.setPort(call.getInt("port", 22));
        config.setUser(call.getString("user", ""));
        config.setPassword(call.getString("password", ""));
        config.setPrivateKey(call.getString("privateKey", ""));
        config.setPassphrase(call.getString("passphrase", ""));
        config.setKnownHostKey(call.getString("knownHostKey", ""));
        config.setCols(call.getInt("cols", 80));
        config.setRows(call.getInt("rows", 24));

        connector.execute(() -> {
            final AtomicBoolean closed = new AtomicBoolean(false);
            try {
                Session session = Sshcore.connect(config, new Listener() {
                    @Override
                    public void onData(byte[] data) {
                        JSObject event = new JSObject();
                        event.put("id", id);
                        event.put("data", Base64.encodeToString(data, Base64.NO_WRAP));
                        notifyListeners("data", event);
                    }

                    @Override
                    public void onClose(String reason) {
                        closed.set(true);
                        Entry entry = sessions.remove(id);
                        if (entry != null) {
                            entry.writer.shutdown();
                        }
                        JSObject event = new JSObject();
                        event.put("id", id);
                        event.put("reason", reason);
                        notifyListeners("close", event);
                    }
                });
                if (!closed.get()) {
                    sessions.put(id, new Entry(session));
                }
                call.resolve();
            } catch (Exception e) {
                call.reject(e.getMessage() != null ? e.getMessage() : "CONNECT_FAILED");
            }
        });
    }

    @PluginMethod
    public void write(PluginCall call) {
        Entry entry = sessions.get(call.getString("id", ""));
        String data = call.getString("data");
        if (entry == null || data == null) {
            call.reject("not connected");
            return;
        }
        final byte[] bytes = Base64.decode(data, Base64.NO_WRAP);
        try {
            entry.writer.execute(() -> {
                try {
                    entry.session.write(bytes);
                } catch (Exception ignored) {
                    // the close event reports the end of the session
                }
            });
        } catch (Exception ignored) {
            // writer already shut down
        }
        call.resolve();
    }

    @PluginMethod
    public void resize(PluginCall call) {
        Entry entry = sessions.get(call.getString("id", ""));
        if (entry != null) {
            try {
                entry.session.resize(call.getInt("cols", 80), call.getInt("rows", 24));
            } catch (Exception ignored) {
                // closed session
            }
        }
        call.resolve();
    }

    /** Runs one command on its own channel (not in the shell); resolves {output}. */
    @PluginMethod
    public void probe(PluginCall call) {
        final Entry entry = sessions.get(call.getString("id", ""));
        final String command = call.getString("command");
        if (entry == null || command == null) {
            call.reject("not connected");
            return;
        }
        final int maxBytes = call.getInt("maxBytes", 16384);
        final int timeoutMs = call.getInt("timeoutMs", 10000);
        connector.execute(() -> {
            try {
                JSObject result = new JSObject();
                result.put("output", entry.session.runProbe(command, maxBytes, timeoutMs));
                call.resolve(result);
            } catch (Exception e) {
                call.reject(e.getMessage() != null ? e.getMessage() : "probe failed");
            }
        });
    }

    @PluginMethod
    public void disconnect(PluginCall call) {
        Entry entry = sessions.get(call.getString("id", ""));
        if (entry != null) {
            connector.execute(entry.session::close);
        }
        call.resolve();
    }

    @Override
    protected void handleOnDestroy() {
        for (Entry entry : sessions.values()) {
            entry.session.close();
        }
        sessions.clear();
        connector.shutdown();
    }
}
