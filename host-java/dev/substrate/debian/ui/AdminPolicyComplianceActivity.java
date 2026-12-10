package dev.substrate.debian.ui;

import android.app.Activity;
import android.app.admin.DevicePolicyManager;
import android.content.Intent;
import android.graphics.Color;
import android.os.Bundle;
import android.os.PersistableBundle;
import android.view.View;
import dev.substrate.debian.engine.DpmAdmin;

/**
 * Mandatory Android 12-17 (API 31-37) post-installation policy compliance handler.
 * Completes offline enterprise compliance immediately with zero network roundtrips.
 */
public class AdminPolicyComplianceActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        View v = new View(this);
        v.setBackgroundColor(Color.BLACK);
        setContentView(v);

        DpmAdmin.applyBaselineEnterprisePolicies(this);

        Intent result = new Intent();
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
