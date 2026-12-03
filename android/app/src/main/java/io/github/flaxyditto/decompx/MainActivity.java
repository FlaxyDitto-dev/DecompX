package io.github.flaxyditto.decompx;

import android.app.Activity;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.view.View;
import android.view.WindowInsets;
import android.webkit.JavascriptInterface;
import android.webkit.WebResourceRequest;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;

import com.chaquo.python.PyObject;
import com.chaquo.python.Python;
import com.chaquo.python.android.AndroidPlatform;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** One WebView showing the bundled page; all analysis runs in Python on a single worker thread. */
public class MainActivity extends Activity {
    private static final int OPEN = 1, SAVE = 2;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private WebView web;
    private String fileName = "program";

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        if (!Python.isStarted()) {
            Python.start(new AndroidPlatform(this));
        }
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.rgb(0x16, 0x1b, 0x22));
        root.setOnApplyWindowInsetsListener((View view, WindowInsets insets) -> {
            view.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });
        web = new WebView(this);
        web.getSettings().setJavaScriptEnabled(true);
        web.getSettings().setAllowFileAccess(false);
        web.getSettings().setAllowContentAccess(false);
        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return true;  // never leave the bundled page
            }
        });
        web.addJavascriptInterface(new Bridge(), "Native");
        web.loadUrl("file:///android_asset/index.html");
        root.addView(web);
        setContentView(root);
    }

    private class Bridge {
        @JavascriptInterface
        public void call(int id, String method, String arguments) {
            worker.execute(() -> script("done(" + id + "," + python(method, arguments) + ")"));
        }

        /** Download progress; runs beside the worker thread, which is busy downloading. */
        @JavascriptInterface
        public String progress() {
            try {
                return Python.getInstance().getModule("mobile").callAttr("progress").toString();
            } catch (RuntimeException error) {
                return "";
            }
        }

        @JavascriptInterface
        public void openFile() {
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("*/*");
            startActivityForResult(intent, OPEN);
        }

        @JavascriptInterface
        public void saveFile() {
            Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("application/octet-stream");
            intent.putExtra(Intent.EXTRA_TITLE, "patched_" + fileName);
            startActivityForResult(intent, SAVE);
        }
    }

    private String python(String method, String arguments) {
        try {
            PyObject module = Python.getInstance().getModule("mobile");
            return module.callAttr("call", method, arguments).toString();
        } catch (RuntimeException error) {  // e.g. a failed import: show it instead of crashing
            return "{\"error\": " + JSONObject.quote(String.valueOf(error.getMessage())) + "}";
        }
    }

    private void script(String code) {
        runOnUiThread(() -> web.evaluateJavascript(code, null));
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        if (result != RESULT_OK || data == null || data.getData() == null) {
            return;
        }
        Uri uri = data.getData();
        worker.execute(() -> {
            try {
                if (request == OPEN) {
                    load(uri);
                } else {
                    store(uri);
                }
            } catch (Exception error) {
                script("nativeStatus(" + JSONObject.quote(String.valueOf(error.getMessage())) + ")");
            }
        });
    }

    /** The picked document is copied into private storage, so the original is never changed. */
    private void load(Uri uri) throws IOException {
        String name = "program";
        try (Cursor cursor = getContentResolver().query(uri, null, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                int column = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (column >= 0 && cursor.getString(column) != null) {
                    name = cursor.getString(column);
                }
            }
        }
        name = name.replaceAll("[^A-Za-z0-9._-]", "_");
        if (name.startsWith(".")) {
            name = "_" + name;
        }
        File copy = new File(getCacheDir(), name);
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            java.nio.file.Files.copy(in, copy.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
        fileName = name;
        script("openPicked(" + JSONObject.quote(copy.getAbsolutePath()) + ")");
    }

    private void store(Uri uri) throws Exception {
        File output = new File(getCacheDir(), "patched.out");
        output.delete();
        JSONObject reply = new JSONObject(python("save", new JSONArray().put(output.getAbsolutePath()).toString()));
        if (reply.has("error")) {
            throw new IOException(reply.getString("error"));
        }
        try (InputStream in = new FileInputStream(output);
             OutputStream out = getContentResolver().openOutputStream(uri, "wt")) {
            byte[] buffer = new byte[65536];
            for (int n; (n = in.read(buffer)) > 0; ) {
                out.write(buffer, 0, n);
            }
        }
        script("nativeStatus('Saved')");
    }

    @Override
    protected void onDestroy() {
        worker.shutdown();
        super.onDestroy();
    }
}
