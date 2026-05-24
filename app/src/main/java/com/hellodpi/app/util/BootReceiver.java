package com.hellodpi.app.util;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.preference.PreferenceManager;
import android.util.Log;

import com.hellodpi.app.vpn.ByeByeDpiVpnService;

/**
 * Boot receiver — auto-starts VPN on device boot if enabled in settings.
 */
public class BootReceiver extends BroadcastReceiver {

    private static final String TAG = "ByeByeDPI-Boot";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) {
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
            boolean autoStart = prefs.getBoolean("auto_start", false);

            if (autoStart) {
                Log.i(TAG, "Auto-starting VPN on boot");
                Intent vpnIntent = new Intent(context, ByeByeDpiVpnService.class);
                vpnIntent.setAction(ByeByeDpiVpnService.ACTION_CONNECT);
                context.startService(vpnIntent);
            }
        }
    }
}
