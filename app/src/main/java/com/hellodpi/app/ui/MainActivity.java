package com.hellodpi.app.ui;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.net.VpnService;
import android.os.Bundle;
import android.speech.tts.TextToSpeech;
import android.view.View;
import android.widget.Button;
import android.widget.TextView;

import androidx.fragment.app.FragmentActivity;

import com.hellodpi.app.R;
import com.hellodpi.app.vpn.ByeByeDpiVpnService;

/**
 * Main activity for ByeByeDPI.
 * Provides simple Start/Stop toggle for VPN connection.
 */
public class MainActivity extends FragmentActivity {

    private static final int VPN_REQUEST_CODE = 0x0F;

    private Button mToggle;
    private Button mSettings;
    private TextView mStatus;
    private boolean mConnecting = false;

    private final BroadcastReceiver mReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            String action = intent.getAction();
            if ("com.hellodpi.app.vpn.STATE_CHANGED".equals(action)) {
                int state = intent.getIntExtra("state", ByeByeDpiVpnService.STATE_DISCONNECTED);
                updateUI(state == ByeByeDpiVpnService.STATE_CONNECTED);
            }
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        mToggle = findViewById(R.id.btn_toggle);
        mSettings = findViewById(R.id.btn_settings);
        mStatus = findViewById(R.id.status_text);

        mToggle.setOnClickListener(v -> toggleVpn());

        mSettings.setOnClickListener(v -> {
            // Open settings activity
            // TODO: launch SettingsActivity
        });

        updateUI(false);
    }

    @Override
    protected void onResume() {
        super.onResume();
        IntentFilter filter = new IntentFilter("com.hellodpi.app.vpn.STATE_CHANGED");
        registerReceiver(mReceiver, filter, RECEIVER_NOT_EXPORTED);
    }

    @Override
    protected void onPause() {
        super.onPause();
        try {
            unregisterReceiver(mReceiver);
        } catch (Exception ignored) {}
    }

    private void toggleVpn() {
        if (mConnecting) return;

        Intent intent = VpnService.prepare(this);
        if (intent != null) {
            mConnecting = true;
            mStatus.setText(R.string.starting);
            startActivityForResult(intent, VPN_REQUEST_CODE);
        } else {
            startVpn();
        }
    }

    private void startVpn() {
        Intent intent = new Intent(this, ByeByeDpiVpnService.class);
        intent.setAction(ByeByeDpiVpnService.ACTION_CONNECT);
        startService(intent);
        updateUI(true);
        mConnecting = false;
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        mConnecting = false;
        if (requestCode == VPN_REQUEST_CODE && resultCode == RESULT_OK) {
            startVpn();
        } else {
            updateUI(false);
        }
    }

    private void updateUI(boolean connected) {
        runOnUiThread(() -> {
            if (connected) {
                mStatus.setText(R.string.connected);
                mToggle.setText(R.string.stop);
                mToggle.setEnabled(true);
            } else {
                mStatus.setText(R.string.disconnected);
                mToggle.setText(R.string.start);
                mToggle.setEnabled(true);
            }
        });
    }
}
