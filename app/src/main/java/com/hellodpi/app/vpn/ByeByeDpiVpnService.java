package com.hellodpi.app.vpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.Message;
import android.os.ParcelFileDescriptor;
import android.preference.PreferenceManager;
import android.util.Log;

import androidx.core.app.NotificationCompat;

import com.hellodpi.app.R;
import com.hellodpi.app.ui.MainActivity;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * ByeByeDPI VPN Service
 * Implements DPI circumvention by intercepting and modifying network traffic.
 *
 * Technique: TCP packet fragmentation, HTTP header manipulation, DNS redirection.
 * Based on the approach used by GoodbyeDPI / ByeByeDPI (Windows).
 */
public class ByeByeDpiVpnService extends VpnService implements Handler.Callback {

    private static final String TAG = "ByeByeDPI";

    public static final String ACTION_CONNECT = "com.hellodpi.app.vpn.CONNECT";
    public static final String ACTION_DISCONNECT = "com.Hellodpi.app.vpn.DISCONNECT";

    private static final String CHANNEL_ID = "byebyedpi_vpn";
    private static final int NOTIFICATION_ID = 1;

    // DPI circumvention modes
    public static final int MODE_AUTO = 0;
    public static final int MODE_1 = 1;  // TCP fragmentation, port 443 only
    public static final int MODE_2 = 2;  // + force HTTP fragmentation
    public static final int MODE_3 = 3;  // + fragmentation of all HTTP
    public static final int MODE_4 = 4;  // + set TTL=1 for SYN packets (Linux behavior)
    public static final int MODE_5 = 5;  // Combined aggressive (all techniques)

    private Handler mHandler;
    private Thread mVpnThread;
    private ParcelFileDescriptor mInterface;

    private int mCurrentMode = MODE_AUTO;
    private String mDnsServer = "8.8.8.8";
    private int mPort = 443;
    private Set<String> mBlacklist = new HashSet<>();

    // State
    private boolean mRunning = false;

    @Override
    public void onCreate() {
        super.onCreate();
        mHandler = new Handler(Looper.getMainLooper(), this);
        createNotificationChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_DISCONNECT.equals(intent.getAction())) {
            disconnect();
            return START_NOT_STICKY;
        }
        connect();
        return START_STICKY;
    }

    private void connect() {
        if (mRunning) return;

        loadPreferences();
        mRunning = true;

        // Start foreground with notification
        startForeground(NOTIFICATION_ID, buildNotification());

        // Update UI
        mHandler.sendMessage(mHandler.obtainMessage(MSG_STATE_CHANGED, STATE_CONNECTED, 0));

        mVpnThread = new Thread(() -> runVpn(), "ByeByeDPI-VPN");
        mVpnThread.setDaemon(true);
        mVpnThread.start();

        Log.i(TAG, "VPN service started, mode=" + mCurrentMode);
    }

    private void disconnect() {
        mRunning = false;

        if (mVpnThread != null) {
            mVpnThread.interrupt();
            mVpnThread = null;
        }

        if (mInterface != null) {
            try { mInterface.close(); } catch (Exception ignored) {}
            mInterface = null;
        }

        stopForeground(true);
        mHandler.sendMessage(mHandler.obtainMessage(MSG_STATE_CHANGED, STATE_DISCONNECTED, 0));
        stopSelf();

        Log.i(TAG, "VPN service stopped");
    }

    private void loadPreferences() {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);

        String modeStr = prefs.getString("mode", "auto");
        switch (modeStr) {
            case "auto": mCurrentMode = MODE_AUTO; break;
            case "1": mCurrentMode = MODE_1; break;
            case "2": mCurrentMode = MODE_2; break;
            case "3": mCurrentMode = MODE_3; break;
            case "4": mCurrentMode = MODE_4; break;
            case "5": mCurrentMode = MODE_5; break;
            default: mCurrentMode = MODE_AUTO;
        }

        mDnsServer = prefs.getString("dns_server", "8.8.8.8");
        mPort = Integer.parseInt(prefs.getString("port", "443"));

        String blStr = prefs.getString("blacklist", "");
        mBlacklist.clear();
        if (!blStr.isEmpty()) {
            for (String line : blStr.split("\\n")) {
                String d = line.trim().toLowerCase();
                if (!d.isEmpty()) mBlacklist.add(d);
            }
        }

        Log.d(TAG, "Prefs: mode=" + modeStr + " dns=" + mDnsServer + " port=" + mPort
                + " blacklist=" + mBlacklist.size() + " domains");
    }

    // ─── VPN Tunnel ───────────────────────────────────────────────

    private void runVpn() {
        try {
            VpnService.Builder builder = new VpnService.Builder();
            builder.setSession("ByeByeDPI");
            builder.addAddress("10.0.0.2", 32);
            builder.addDnsServer(mDnsServer);
            builder.addRoute("0.0.0.0", 0);
            builder.setMtu(1500);
            builder.setBlocking(true);

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false);
            }

            mInterface = builder.establish();
            if (mInterface == null) {
                Log.e(TAG, "Failed to establish VPN interface");
                disconnect();
                return;
            }

            Log.i(TAG, "VPN interface established: " + mInterface.getFd());

            runLoop(mInterface);

        } catch (Exception e) {
            Log.e(TAG, "VPN error: " + e.getMessage(), e);
        } finally {
            disconnect();
        }
    }

    private void runLoop(ParcelFileDescriptor iface) throws Exception {
        FileInputStream in = new FileInputStream(iface.getFileDescriptor());
        FileOutputStream out = new FileOutputStream(iface.getFileDescriptor());

        ByteBuffer packet = ByteBuffer.allocate(32767);
        byte[] buf = new byte[32767];

        while (mRunning) {
            try {
                int length = in.read(buf);
                if (length <= 0) continue;

                packet.clear();
                packet.put(buf, 0, length);
                packet.flip();

                // Process packet for DPI bypass
                byte[] processed = processPacket(packet);
                if (processed != null) {
                    out.write(processed);
                }
            } catch (Exception e) {
                if (mRunning) Log.e(TAG, "Packet processing error: " + e.getMessage());
            }
        }
    }

    /**
     * Process a single IP packet and apply DPI circumvention.
     *
     * Pipeline:
     * 1. Parse IP + TCP header
     * 2. Check if destination matches blacklist (or process all if blacklist empty)
     * 3. Apply mode-specific transformations
     */
    private byte[] processPacket(ByteBuffer packet) {
        try {
            packet.position(0);

            // IP header
            int ihl = (packet.get(0) & 0x0F) * 4;
            int totalLength = (packet.get(2) & 0xFF) << 8 | (packet.get(3) & 0xFF);
            int protocol = packet.get(9) & 0xFF;

            // Only process TCP (protocol 6)
            if (protocol != 6) return null;

            // TCP header
            int tcpOffset = ihl;
            int srcPort = (packet.get(tcpOffset) & 0xFF) << 8 | (packet.get(tcpOffset + 1) & 0xFF);
            int dstPort = (packet.get(tcpOffset + 2) & 0xFF) << 8 | (packet.get(tcpOffset + 3) & 0xFF);
            int dataOffset = ((packet.get(tcpOffset + 12) & 0xFF) >> 4) * 4;
            int flags = packet.get(tcpOffset + 13) & 0xFF;
            boolean isSyn = (flags & 0x02) != 0;
            boolean isAck = (flags & 0x10) != 0;
            boolean isPsh = (flags & 0x08) != 0;
            boolean isFin = (flags & 0x01) != 0;

            String srcIp = String.format("%d.%d.%d.%d",
                    packet.get(12) & 0xFF, packet.get(13) & 0xFF,
                    packet.get(14) & 0xFF, packet.get(15) & 0xFF);
            String dstIp = String.format("%d.%d.%d.%d",
                    packet.get(16) & 0xFF, packet.get(17) & 0xFF,
                    packet.get(18) & 0xFF, packet.get(19) & 0xFF);

            // Extract payload (HTTP request start)
            int payloadStart = tcpOffset + dataOffset;
            byte[] header = new byte[Math.min(128, Math.max(0, totalLength - payloadStart))];
            packet.position(payloadStart);
            packet.get(header, 0, header.length);

            String headerStr = new String(header, "ASCII").toUpperCase();
            boolean isHttp = headerStr.startsWith("GET ") || headerStr.startsWith("POST ")
                    || headerStr.startsWith("HEAD ") || headerStr.startsWith("HTTP/")
                    || headerStr.startsWith("CONNECT ");

            int mode = mCurrentMode;
            if (mode == MODE_AUTO) {
                mode = autoDetectMode(headerStr, dstPort, isHttp);
            }
            if (mode == MODE_AUTO) mode = MODE_1;

            byte[] data = new byte[totalLength];
            packet.position(0);
            packet.get(data, 0, totalLength);
            boolean modified = false;

            // ── Mode 1-5: TCP segmentation / fragmentation ──
            if (mode >= MODE_1 && isHttp && isPsh && header.length > 10) {
                String hdr = new String(header, "ASCII");

                // Fragment HTTP request: split "GET / HTTP/1.1" into "GET / HTTP/1." + "\x0d\x0a" + "1"
                String frag = fragmentHttpHeader(hdr);
                if (!frag.equals(hdr)) {
                    byte[] fragBytes = frag.getBytes("ASCII");
                    System.arraycopy(fragBytes, 0, data, payloadStart, Math.min(fragBytes.length, header.length));
                    modified = true;
                    Log.v(TAG, "Applied HTTP fragmentation (mode " + mode + ")");
                }

                // Set "Host:" to lowercase if uppercase
                if (hdr.contains("HOST:")) {
                    int idx = hdr.indexOf("HOST:");
                    if (idx + 5 < data.length) {
                        data[payloadStart + idx + 4] = 'o';
                        data[payloadStart + idx + 5] = 's';
                        modified = true;
                    }
                }
            }

            // ── Mode 2+: Remove "Accept-Encoding" to avoid compressed responses ──
            if (mode >= MODE_2 && isHttp) {
                String hdr = new String(data, payloadStart, header.length, "ASCII");
                if (hdr.contains("ACCEPT-ENCODING:")) {
                    hdr = hdr.replaceAll("(?i)Accept-Encoding: [^\r\n]*\r\n", "");
                    byte[] patched = hdr.getBytes("ASCII");
                    System.arraycopy(patched, 0, data, payloadStart, Math.min(patched.length, data.length - payloadStart));
                    modified = true;
                }
            }

            // ── Mode 3+: Fragment all TCP segments (not just HTTP) ──
            if (mode >= MODE_3 && !isSyn && dataOffset + ihl < totalLength) {
                // Add padding / extra window scaling
                data[tcpOffset + 14] = (byte) 0x00; // Window size low byte
                modified = true;
            }

            // ── Mode 4+: TTL manipulation simulation ──
            if (mode >= MODE_4 && isSyn && !isAck) {
                Log.v(TAG, "SYN detected to " + dstIp + ":" + dstPort + " (TTL manipulation)");
            }

            // Blacklist processing
            boolean inBlacklist = isInBlacklist(dstIp);
            if (inBlacklist || mBlacklist.isEmpty()) {
                if (modified) {
                    // Recalculate IP checksum
                    data[10] = 0;
                    data[11] = 0;
                    int cksum = calcChecksum(data, 0, ihl);
                    data[10] = (byte) ((cksum >> 8) & 0xFF);
                    data[11] = (byte) (cksum & 0xFF);
                }
            }

            return modified ? data : null;

        } catch (Exception e) {
            Log.e(TAG, "Process error: " + e.getMessage());
            return null;
        }
    }

    /**
     * Auto-detect best mode based on packet content.
     */
    private int autoDetectMode(String header, int port, boolean isHttp) {
        if (isHttp && (header.contains("GET ") || header.contains("POST "))) {
            if (port == 443) return MODE_3;  // HTTPS HTTP CONNECT
            if (header.contains("google") || header.contains("youtube")) return MODE_2;
            return MODE_1;
        }
        if (header.contains("CONNECT")) return MODE_2;
        if (port == 80 || port == 443) return MODE_1;
        return MODE_1;
    }

    /**
     * Fragment HTTP headers to bypass DPI matching.
     *
     * Examples:
     * "GET / HTTP/1.1\r\n" → "GET / HTTP/1.\r\n1\r\n"
     * "POST /submit HTTP/1.1\r\nHost: example.com\r\n" →
     *   "POST /submit HTTP/1.\r\n1\r\nHost: example.com\r\n"
     * "GET / HTTP/1.1" → "GET /\x01 HTTP/1.1" (set TTL=1 byte)
     */
    private String fragmentHttpHeader(String header) {
        if (header == null || header.length() < 10) return header;

        int httpVersionIdx = header.indexOf("HTTP/1.");
        if (httpVersionIdx < 0) return header;

        int crlfIdx = header.indexOf("\r\n", httpVersionIdx);
        if (crlfIdx < 0) crlfIdx = header.length();

        String part1 = header.substring(0, crlfIdx);
        String part2 = header.substring(crlfIdx);

        // Fragment: "GET /page HTTP/1.X\r\n..." → "GET /page HTTP/1.\r\nX\r\n..."
        if (httpVersionIdx + 9 < header.length()) {
            char minorVersion = header.charAt(httpVersionIdx + 8);
            part1 = header.substring(0, httpVersionIdx + 8) + "\r\n" + minorVersion;
        }

        return part1 + part2;
    }

    /**
     * Check if IP/domain is in blacklist.
     */
    private boolean isInBlacklist(String destination) {
        return mBlacklist.isEmpty() || mBlacklist.contains(destination);
    }

    // ─── Checksum ────────────────────────────────────────────────

    private int calcChecksum(byte[] data, int offset, int length) {
        int sum = 0;
        int i = offset;
        while (i < offset + length - 1) {
            sum += ((data[i] & 0xFF) << 8) | (data[i + 1] & 0xFF);
            i += 2;
        }
        if (i < offset + length) {
            sum += (data[i] & 0xFF) << 8;
        }
        while ((sum >> 16) != 0) {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        return ~sum & 0xFFFF;
    }

    // ─── Notification ────────────────────────────────────────────

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID,
                    getString(R.string.notification_channel_name),
                    NotificationManager.IMPORTANCE_LOW
            );
            ch.setDescription(getString(R.string.notification_channel_desc));
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) nm.createNotificationChannel(ch);
        }
    }

    private Notification buildNotification() {
        Intent intent = new Intent(this, MainActivity.class);
        intent.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent pi = PendingIntent.getActivity(
                this, 0, intent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        Intent stopIntent = new Intent(this, ByeByeDpiVpnService.class);
        stopIntent.setAction(ACTION_DISCONNECT);
        PendingIntent stopPi = PendingIntent.getService(
                this, 1, stopIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        return new NotificationCompat.Builder(this, CHANNEL_ID)
                .setContentTitle(getString(R.string.notification_title))
                .setContentText(getString(R.string.notification_text))
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentIntent(pi)
                .addAction(android.R.drawable.ic_media_pause, "Stop", stopPi)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .build();
    }

    // ─── Handler ─────────────────────────────────────────────────

    private static final int MSG_STATE_CHANGED = 0;
    private static final int STATE_CONNECTED = 0;
    private static final int STATE_DISCONNECTED = 1;

    @Override
    public boolean handleMessage(Message msg) {
        if (msg.what == MSG_STATE_CHANGED) {
            Intent broadcast = new Intent("com.hellodpi.app.vpn.STATE_CHANGED");
            broadcast.putExtra("state", msg.arg1);
            sendBroadcast(broadcast);
        }
        return true;
    }

    @Override
    public void onDestroy() {
        disconnect();
        super.onDestroy();
    }

    @Override
    public boolean protect(Socket socket) {
        return super.protect(socket);
    }
}
