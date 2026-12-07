package com.claudebrowsershortcuts.watch;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Bundle;
import android.widget.Toast;

/** Each launcher icon opens its manifest-defined page in the watch's Samsung Internet session. */
public final class OpenClaudeActivity extends Activity {
    /** Open the tapped alias and finish immediately, including when Android restores a saved instance. */
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        try {
            ActivityInfo shortcut = getPackageManager().getActivityInfo(
                    getIntent().getComponent(), PackageManager.GET_META_DATA);
            if (shortcut.metaData != null && shortcut.metaData.containsKey("destination")) {
                Uri page = Uri.parse(shortcut.metaData.getString("destination"));
                Intent view = new Intent(Intent.ACTION_VIEW, page)
                        .addCategory(Intent.CATEGORY_BROWSABLE)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        .setPackage("com.sec.android.app.sbrowser");
                startActivity(view);
            }
        } catch (ActivityNotFoundException e) {
            Toast.makeText(this, "Install or enable Samsung Internet on this watch.", Toast.LENGTH_LONG).show();
        } catch (PackageManager.NameNotFoundException e) {
            Toast.makeText(this, "Open Claude from its watch app icon.", Toast.LENGTH_SHORT).show();
        } finally {
            finish();
        }
    }
}
