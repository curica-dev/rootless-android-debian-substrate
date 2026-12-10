package dev.substrate.debian.ui;

import android.app.Activity;
import android.app.admin.DevicePolicyManager;
import android.content.Intent;
import android.graphics.Color;
import android.os.Build;
import android.os.Bundle;
import android.os.PersistableBundle;
import android.view.View;

/**
 * Mandatory Android 12-17 (API 31-37) provisioning mode handler.
 * Responds immediately with PROVISIONING_MODE_FULLY_MANAGED_DEVICE for air-gapped QR enrollment.
 */
public class GetProvisioningModeActivity extends Activity {
    private static final String EXTRA_PROVISIONING_MODE =
            "android.app.extra.PROVISIONING_MODE";
    private static final String EXTRA_PROVISIONING_SKIP_EDUCATION_SCREENS =
            "android.app.extra.PROVISIONING_SKIP_EDUCATION_SCREENS";
    private static final int PROVISIONING_MODE_FULLY_MANAGED_DEVICE = 1;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        View v = new View(this);
        v.setBackgroundColor(Color.BLACK);
        setContentView(v);

        Intent result = new Intent();
        int mode = PROVISIONING_MODE_FULLY_MANAGED_DEVICE;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            mode = DevicePolicyManager.PROVISIONING_MODE_FULLY_MANAGED_DEVICE;
        }
        result.putExtra(EXTRA_PROVISIONING_MODE, mode);
        result.putExtra(EXTRA_PROVISIONING_SKIP_EDUCATION_SCREENS, true);

        Intent incoming = getIntent();
        if (incoming != null) {
            PersistableBundle adminExtras = incoming.getParcelableExtra(
                    DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE);
            if (adminExtras != null) {
                result.putExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, adminExtras);
            }
        }

        setResult(Activity.RESULT_OK, result);
        finish();
    }
}
