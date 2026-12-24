package com.cipherchat.app;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.net.http.SslError;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.text.InputType;
import android.util.Base64;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.webkit.CookieManager;
import android.webkit.GeolocationPermissions;
import android.webkit.JavascriptInterface;
import android.webkit.PermissionRequest;
import android.webkit.SslErrorHandler;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Cipher Android wrapper.
 *
 * A small WebView shell around a Cipher server chosen by the user on first run.
 * Private keys, messages, and the vault stay in the WebView's on-device storage.
 * The wrapper adds Android permissions, a file picker, camera/microphone access,
 * and saving downloads to the device's Downloads folder.
 */
public class MainActivity extends Activity {
    private static final int BG = Color.parseColor("#0b141a");
    private static final int PANEL = Color.parseColor("#111b21");
    private static final int BORDER = Color.parseColor("#2a3942");
    private static final int ACCENT = Color.parseColor("#06cf9c");
    private static final int ACCENT_DARK = Color.parseColor("#04120e");
    private static final int TEXT = Color.parseColor("#e9edef");
    private static final int MUTED = Color.parseColor("#8696a0");
    private static final int HINT = Color.parseColor("#667781");
    private static final int ERROR = Color.parseColor("#ff8a80");
    private static final int REQ_FILE = 4101;
    private static final int REQ_PERM = 4102;
    private static final String PREFS = "cipher";
    private static final String KEY_SERVER = "server_url";

    private FrameLayout root;
    private WebView webView;
    private String serverOrigin = "";
    private ValueCallback<Uri[]> pendingFileCallback;
    private PermissionRequest pendingPermissionRequest;
    private List<String> pendingPermissionResources = new ArrayList<>();
    private ExecutorService ioExecutor;
    private SharedPreferences prefs;

    private Button setupButton;
    private ProgressBar setupProgress;
    private TextView setupStatusView;
    private EditText setupInput;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ioExecutor = Executors.newSingleThreadExecutor();
        prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        Window window = getWindow();
        // Block screenshots and screen recording in this Android app.
        // FLAG_SECURE also hides the app preview in the recent apps list.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        window.setStatusBarColor(BG);
        window.setNavigationBarColor(BG);

        root = new FrameLayout(this);
        root.setBackgroundColor(BG);
        setContentView(root);

        String saved = prefs.getString(KEY_SERVER, "");
        String origin = normalizeOrigin(saved);
        if (!origin.isEmpty()) {
            showWebView(origin);
        } else {
            showSetup(saved);
        }
    }

    @Override
    protected void onDestroy() {
        if (webView != null) {
            root.removeView(webView);
            webView.destroy();
            webView = null;
        }
        if (ioExecutor != null) ioExecutor.shutdownNow();
        super.onDestroy();
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (webView != null) webView.onPause();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (webView != null) webView.onResume();
    }

    @SuppressWarnings("deprecation")
    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
            return;
        }
        super.onBackPressed();
    }

    private int dp(int value) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value, getResources().getDisplayMetrics()));
    }

    // ---------- Server setup screen ----------

    private void showSetup(String prefill) {
        if (webView != null) {
            root.removeView(webView);
            webView.destroy();
            webView = null;
        }
        pendingFileCallback = null;
        pendingPermissionRequest = null;
        serverOrigin = "";
        root.removeAllViews();

        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(BG);
        scroll.setFillViewport(true);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER_VERTICAL);
        int pad = dp(28);
        box.setPadding(pad, pad, pad, pad);
        box.setBackgroundColor(BG);
        scroll.addView(box, new ScrollView.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(scroll, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        TextView title = new TextView(this);
        title.setText("Cipher");
        title.setTextColor(TEXT);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 36);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setGravity(Gravity.CENTER_HORIZONTAL);
        box.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("Private messenger");
        subtitle.setTextColor(ACCENT);
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        subtitle.setGravity(Gravity.CENTER_HORIZONTAL);
        subtitle.setPadding(0, dp(2), 0, dp(26));
        box.addView(subtitle);

        TextView lead = new TextView(this);
        lead.setText("Enter your Cipher server address to connect.");
        lead.setTextColor(TEXT);
        lead.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        lead.setTypeface(Typeface.DEFAULT_BOLD);
        lead.setPadding(0, 0, 0, dp(8));
        box.addView(lead);

        TextView help = new TextView(this);
        help.setText("Use an HTTPS address for calls, voice notes, and photos. HTTP is allowed only for local tests and is not encrypted.");
        help.setTextColor(MUTED);
        help.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        help.setLineSpacing(dp(3), 1f);
        help.setPadding(0, 0, 0, dp(18));
        box.addView(help);

        final EditText input = new EditText(this);
        input.setHint("https://cipher.example.com");
        input.setHintTextColor(HINT);
        input.setTextColor(TEXT);
        input.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        input.setSingleLine(true);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        input.setImeOptions(EditorInfo.IME_ACTION_GO);
        input.setText(prefill == null ? "" : prefill);
        input.setSelectAllOnFocus(false);
        GradientDrawable inputBg = new GradientDrawable();
        inputBg.setColor(PANEL);
        inputBg.setCornerRadius(dp(12));
        inputBg.setStroke(dp(1), BORDER);
        input.setBackground(inputBg);
        input.setPadding(dp(14), dp(14), dp(14), dp(14));
        box.addView(input, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        final Button button = new Button(this);
        button.setText("Connect");
        button.setAllCaps(false);
        button.setTextColor(ACCENT_DARK);
        button.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        button.setTypeface(Typeface.DEFAULT_BOLD);
        GradientDrawable buttonBg = new GradientDrawable();
        buttonBg.setColor(ACCENT);
        buttonBg.setCornerRadius(dp(24));
        button.setBackground(buttonBg);
        LinearLayout.LayoutParams buttonParams = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        buttonParams.topMargin = dp(18);
        box.addView(button, buttonParams);

        final ProgressBar progress = new ProgressBar(this);
        progress.setVisibility(View.GONE);
        LinearLayout.LayoutParams progressParams = new LinearLayout.LayoutParams(dp(32), dp(32));
        progressParams.topMargin = dp(14);
        progressParams.gravity = Gravity.CENTER_HORIZONTAL;
        box.addView(progress, progressParams);

        final TextView status = new TextView(this);
        status.setTextColor(ERROR);
        status.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        status.setGravity(Gravity.CENTER_HORIZONTAL);
        status.setPadding(0, dp(12), 0, 0);
        status.setVisibility(View.GONE);
        box.addView(status);

        TextView localHint = new TextView(this);
        localHint.setText("On an Android emulator, your computer's server is at http://10.0.2.2:4377. On a phone, use your server's HTTPS address or its local network address.");
        localHint.setTextColor(HINT);
        localHint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        localHint.setLineSpacing(dp(3), 1f);
        localHint.setPadding(0, dp(26), 0, 0);
        box.addView(localHint);

        setupButton = button;
        setupProgress = progress;
        setupStatusView = status;
        setupInput = input;

        button.setOnClickListener(v -> {
            hideKeyboard(input);
            attemptConnect(input.getText().toString());
        });
        input.setOnEditorActionListener((v, actionId, event) -> {
            if (actionId == EditorInfo.IME_ACTION_GO || actionId == EditorInfo.IME_ACTION_DONE) {
                hideKeyboard(input);
                attemptConnect(input.getText().toString());
                return true;
            }
            return false;
        });
    }

    private void hideKeyboard(View view) {
        InputMethodManager imm = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) imm.hideSoftInputFromWindow(view.getWindowToken(), 0);
    }

    private void setSetupBusy(boolean busy) {
        if (setupButton != null) {
            setupButton.setEnabled(!busy);
            setupButton.setText(busy ? "Connecting…" : "Connect");
        }
        if (setupProgress != null) setupProgress.setVisibility(busy ? View.VISIBLE : View.GONE);
        if (busy && setupStatusView != null) setupStatusView.setVisibility(View.GONE);
    }

    private void setSetupStatus(String message, boolean isError) {
        if (setupStatusView == null) return;
        setupStatusView.setText(message);
        setupStatusView.setTextColor(isError ? ERROR : MUTED);
        setupStatusView.setVisibility(View.VISIBLE);
    }

    private void attemptConnect(String raw) {
        final String origin = normalizeOrigin(raw);
        if (origin.isEmpty()) {
            setSetupStatus("Enter a server address like https://cipher.example.com.", true);
            if (setupInput != null) setupInput.requestFocus();
            return;
        }
        if (origin.startsWith("http://") && !isLocalOrigin(origin)) {
            new AlertDialog.Builder(this)
                    .setTitle("Use an unencrypted address?")
                    .setMessage("HTTP does not protect your password, chats, or calls on the network. Use HTTP only on a network you trust. Use HTTPS for the internet.")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Continue", (dialog, which) -> connectTo(origin))
                    .show();
            return;
        }
        connectTo(origin);
    }

    private void connectTo(final String origin) {
        setSetupBusy(true);
        ioExecutor.execute(() -> {
            final boolean ok = checkHealth(origin);
            runOnUiThread(() -> {
                if (setupButton == null) return; // The user already moved on.
                setSetupBusy(false);
                if (ok) {
                    prefs.edit().putString(KEY_SERVER, origin).apply();
                    showWebView(origin);
                } else {
                    setSetupStatus("Could not reach a Cipher server at this address. Check the address and your connection, then try again.", true);
                }
            });
        });
    }

    private boolean checkHealth(String origin) {
        HttpURLConnection conn = null;
        InputStream in = null;
        try {
            URL url = new URL(origin + "/api/health");
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(7000);
            conn.setReadTimeout(7000);
            conn.setRequestMethod("GET");
            conn.setUseCaches(false);
            if (conn.getResponseCode() != 200) return false;
            in = conn.getInputStream();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[2048];
            int read;
            int total = 0;
            while ((read = in.read(buffer)) != -1 && total < 16384) {
                out.write(buffer, 0, read);
                total += read;
            }
            return out.toString("UTF-8").contains("\"ok\":true");
        } catch (Exception error) {
            return false;
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (IOException ignored) {
                    /* ignore */
                }
            }
            if (conn != null) conn.disconnect();
        }
    }

    private String normalizeOrigin(String raw) {
        if (raw == null) return "";
        String text = raw.trim();
        if (text.isEmpty()) return "";
        if (!text.matches("(?i)^[a-z][a-z0-9+.-]*://.*")) {
            text = "https://" + text;
        }
        try {
            URL url = new URL(text);
            String protocol = url.getProtocol().toLowerCase();
            if (!protocol.equals("http") && !protocol.equals("https")) return "";
            if (url.getUserInfo() != null) return "";
            String host = url.getHost();
            if (host == null || host.isEmpty()) return "";
            String path = url.getPath();
            if (path != null && !path.isEmpty() && !path.equals("/")) return "";
            int port = url.getPort();
            String origin = protocol + "://" + host.toLowerCase();
            if (port > 0 && !((protocol.equals("http") && port == 80) || (protocol.equals("https") && port == 443))) {
                origin += ":" + port;
            }
            return origin;
        } catch (Exception error) {
            return "";
        }
    }

    private boolean isLocalOrigin(String origin) {
        try {
            String host = new URL(origin).getHost().toLowerCase();
            return host.equals("localhost") || host.equals("127.0.0.1") || host.equals("10.0.2.2") || host.equals("::1") || host.equals("[::1]");
        } catch (Exception error) {
            return false;
        }
    }

    // ---------- WebView ----------

    private void showWebView(String origin) {
        root.removeAllViews();
        setupButton = null;
        setupProgress = null;
        setupStatusView = null;
        setupInput = null;
        serverOrigin = origin;

        WebView view = new WebView(this);
        webView = view;
        view.setBackgroundColor(BG);
        view.setLayoutParams(new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        WebSettings settings = view.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setDatabaseEnabled(true);
        settings.setMediaPlaybackRequiresUserGesture(false);
        settings.setJavaScriptCanOpenWindowsAutomatically(false);
        settings.setSupportMultipleWindows(false);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(true);
        settings.setBuiltInZoomControls(false);
        settings.setDisplayZoomControls(false);
        settings.setSupportZoom(false);
        settings.setCacheMode(WebSettings.LOAD_DEFAULT);
        settings.setUserAgentString(settings.getUserAgentString() + " CipherAndroid/1.0");
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);

        CookieManager cookies = CookieManager.getInstance();
        cookies.setAcceptCookie(true);
        cookies.setAcceptThirdPartyCookies(view, false);

        view.setWebViewClient(new CipherWebViewClient());
        view.setWebChromeClient(new CipherChromeClient());
        view.addJavascriptInterface(new AndroidBridge(), "CipherAndroid");

        root.addView(view);
        view.loadUrl(origin + "/");
    }

    private void showLoadError() {
        if (webView == null) return;
        String origin = serverOrigin;
        showSetup(origin);
        setSetupStatus("Could not load Cipher from this server. Check the address and your connection, then press Connect.", true);
    }

    private boolean isSameOrigin(String url) {
        try {
            Uri uri = Uri.parse(url);
            Uri base = Uri.parse(serverOrigin);
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase();
            String baseScheme = base.getScheme() == null ? "" : base.getScheme().toLowerCase();
            String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase();
            String baseHost = base.getHost() == null ? "" : base.getHost().toLowerCase();
            int port = uri.getPort();
            int basePort = base.getPort();
            if (port < 0) port = scheme.equals("https") ? 443 : 80;
            if (basePort < 0) basePort = baseScheme.equals("https") ? 443 : 80;
            return scheme.equals(baseScheme) && host.equals(baseHost) && port == basePort;
        } catch (Exception error) {
            return false;
        }
    }

    private boolean handleNavigation(String url) {
        if (url == null || url.startsWith("about:blank")) return false;
        Uri uri;
        try {
            uri = Uri.parse(url);
        } catch (Exception error) {
            return true;
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase();
        if ((scheme.equals("http") || scheme.equals("https")) && isSameOrigin(url)) return false;
        try {
            if (scheme.equals("http") || scheme.equals("https")) {
                startActivity(new Intent(Intent.ACTION_VIEW, uri));
            }
        } catch (Exception ignored) {
            /* Ignore links that no browser can open. */
        }
        return true;
    }

    private class CipherWebViewClient extends WebViewClient {
        @Override
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
            return handleNavigation(request.getUrl().toString());
        }

        @SuppressWarnings("deprecation")
        @Override
        public boolean shouldOverrideUrlLoading(WebView view, String url) {
            return handleNavigation(url);
        }

        @Override
        public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
            if (request.isForMainFrame()) {
                runOnUiThread(MainActivity.this::showLoadError);
            }
        }

        @Override
        public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
            handler.cancel();
            runOnUiThread(MainActivity.this::showLoadError);
        }
    }

    private class CipherChromeClient extends WebChromeClient {
        @Override
        public void onPermissionRequest(final PermissionRequest request) {
            runOnUiThread(() -> handleWebPermission(request));
        }

        @Override
        public void onGeolocationPermissionsShowPrompt(String origin, GeolocationPermissions.Callback callback) {
            callback.invoke(origin, false, false);
        }

        @Override
        public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback, FileChooserParams params) {
            if (pendingFileCallback != null) {
                try {
                    pendingFileCallback.onReceiveValue(null);
                } catch (Exception ignored) {
                    /* ignore */
                }
            }
            pendingFileCallback = callback;
            Intent intent;
            try {
                intent = params.createIntent();
            } catch (Exception error) {
                intent = null;
            }
            if (intent == null) {
                intent = new Intent(Intent.ACTION_GET_CONTENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("*/*");
            }
            if (params.getMode() == FileChooserParams.MODE_OPEN_MULTIPLE) {
                intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
            }
            try {
                startActivityForResult(Intent.createChooser(intent, "Choose a file"), REQ_FILE);
                return true;
            } catch (Exception error) {
                pendingFileCallback = null;
                callback.onReceiveValue(null);
                return false;
            }
        }
    }

    private void handleWebPermission(PermissionRequest request) {
        List<String> wanted = new ArrayList<>();
        boolean needMic = false;
        boolean needCamera = false;
        for (String resource : request.getResources()) {
            if (PermissionRequest.RESOURCE_AUDIO_CAPTURE.equals(resource)) {
                wanted.add(resource);
                needMic = true;
            } else if (PermissionRequest.RESOURCE_VIDEO_CAPTURE.equals(resource)) {
                wanted.add(resource);
                needCamera = true;
            }
        }
        if (wanted.isEmpty()) {
            request.deny();
            return;
        }
        if (pendingPermissionRequest != null) {
            try {
                pendingPermissionRequest.deny();
            } catch (Exception ignored) {
                /* ignore */
            }
        }
        pendingPermissionRequest = request;
        pendingPermissionResources = wanted;

        List<String> missing = new ArrayList<>();
        if (needMic && checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
            missing.add(Manifest.permission.RECORD_AUDIO);
        }
        if (needCamera && checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            missing.add(Manifest.permission.CAMERA);
        }
        if (missing.isEmpty()) {
            request.grant(wanted.toArray(new String[0]));
            pendingPermissionRequest = null;
            pendingPermissionResources = new ArrayList<>();
            return;
        }
        requestPermissions(missing.toArray(new String[0]), REQ_PERM);
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode != REQ_PERM) return;
        PermissionRequest request = pendingPermissionRequest;
        List<String> wanted = pendingPermissionResources;
        pendingPermissionRequest = null;
        pendingPermissionResources = new ArrayList<>();
        if (request == null) return;
        boolean needMic = wanted.contains(PermissionRequest.RESOURCE_AUDIO_CAPTURE);
        boolean needCamera = wanted.contains(PermissionRequest.RESOURCE_VIDEO_CAPTURE);
        boolean micOk = !needMic || checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED;
        boolean cameraOk = !needCamera || checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED;
        if (micOk && cameraOk) request.grant(wanted.toArray(new String[0]));
        else request.deny();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == REQ_FILE) {
            ValueCallback<Uri[]> callback = pendingFileCallback;
            pendingFileCallback = null;
            if (callback == null) return;
            Uri[] results = null;
            if (resultCode == RESULT_OK && data != null) {
                if (data.getClipData() != null) {
                    int count = data.getClipData().getItemCount();
                    List<Uri> uris = new ArrayList<>();
                    for (int i = 0; i < count; i++) {
                        Uri uri = data.getClipData().getItemAt(i).getUri();
                        if (uri != null) uris.add(uri);
                    }
                    if (!uris.isEmpty()) results = uris.toArray(new Uri[0]);
                } else if (data.getData() != null) {
                    results = new Uri[] { data.getData() };
                }
            }
            callback.onReceiveValue(results);
            return;
        }
        super.onActivityResult(requestCode, resultCode, data);
    }

    // ---------- Native bridge for downloads and changing server ----------

    private class AndroidBridge {
        @JavascriptInterface
        public void changeServer() {
            runOnUiThread(() -> showSetup(serverOrigin));
        }

        @JavascriptInterface
        public void saveBase64(final String name, final String mime, final String base64) {
            final String safeName = sanitizeFileName(name);
            final String safeMime = (mime == null || mime.trim().isEmpty()) ? "application/octet-stream" : mime.trim();
            try {
                byte[] bytes = Base64.decode(base64 == null ? "" : base64, Base64.DEFAULT);
                String where;
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    ContentValues values = new ContentValues();
                    values.put(MediaStore.Downloads.DISPLAY_NAME, safeName);
                    values.put(MediaStore.Downloads.MIME_TYPE, safeMime);
                    values.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/Cipher");
                    values.put(MediaStore.Downloads.IS_PENDING, 1);
                    Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                    if (uri == null) throw new IOException("Could not create download entry.");
                    OutputStream out = getContentResolver().openOutputStream(uri);
                    if (out == null) throw new IOException("Could not open download.");
                    try {
                        out.write(bytes);
                    } finally {
                        out.close();
                    }
                    ContentValues done = new ContentValues();
                    done.put(MediaStore.Downloads.IS_PENDING, 0);
                    getContentResolver().update(uri, done, null, null);
                    where = "Downloads/Cipher/" + safeName;
                } else {
                    File base = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
                    if (base == null) base = getFilesDir();
                    File dir = new File(base, "Cipher");
                    if (!dir.exists() && !dir.mkdirs()) throw new IOException("Could not create download folder.");
                    File outFile = new File(dir, safeName);
                    FileOutputStream out = new FileOutputStream(outFile);
                    try {
                        out.write(bytes);
                    } finally {
                        out.close();
                    }
                    where = outFile.getAbsolutePath();
                }
                final String message = "Saved " + safeName + " to " + where;
                runOnUiThread(() -> Toast.makeText(MainActivity.this, message, Toast.LENGTH_LONG).show());
            } catch (Exception error) {
                runOnUiThread(() -> Toast.makeText(MainActivity.this, "Could not save the file.", Toast.LENGTH_SHORT).show());
            }
        }
    }

    private String sanitizeFileName(String name) {
        String value = name == null ? "" : name;
        value = value.replaceAll("[\\\\/:*?\"<>|\\p{Cntrl}]", "_").trim();
        while (value.startsWith(".")) value = value.substring(1);
        if (value.isEmpty()) value = "file";
        if (value.length() > 100) value = value.substring(0, 100);
        return value;
    }
}
