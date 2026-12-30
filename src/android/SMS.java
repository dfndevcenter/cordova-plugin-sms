package com.sms;

import org.apache.cordova.CordovaPlugin;
import org.apache.cordova.CallbackContext;
import org.apache.cordova.CordovaInterface;
import org.apache.cordova.CordovaWebView;
import org.apache.cordova.PluginResult;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Bundle;

import com.google.android.gms.auth.api.phone.SmsRetriever;
import com.google.android.gms.auth.api.phone.SmsRetrieverClient;
import com.google.android.gms.common.api.CommonStatusCodes;
import com.google.android.gms.common.api.Status;

import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.HashMap;
import java.util.Map;
import java.util.Random;
import java.util.ArrayList;
import java.util.List;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.SecureRandom;
import java.security.NoSuchAlgorithmException;
import java.security.MessageDigest;

import android.app.Activity;
import android.util.Base64;
import android.util.Log;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.PackageManager.NameNotFoundException;
import android.content.pm.Signature;
import android.content.Context;
import android.annotation.SuppressLint;
import android.os.Build;
import androidx.annotation.NonNull;

import java.util.Set;
import java.util.HashSet;
import java.util.Locale;
import java.util.Collections;

/**
 * This class echoes a string called from JavaScript.
 */
public class SMS extends CordovaPlugin {

    BroadcastReceiver smsBroadcastReceiver;
    private static final int REQ_USER_CONSENT = 200;
    private CallbackContext callback = null;
    private CordovaPlugin plugin = null;

    @Override
    public boolean execute(String action, JSONArray args, CallbackContext callbackContext) throws JSONException {
        this.callback = callbackContext;
        this.plugin = this;
        switch (action) {
            case "start":
                return this.start(callbackContext);
            case "startWatching":
                this.startWatching();
                return true;
            case "stop":
                this.stop();
                return true;
        }
        return false;
    }

    private boolean start(CallbackContext callback) {
        if ("start".isEmpty()) {
            smsBroadcastReceiver = new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    if (intent.getAction().equals(SmsRetriever.SMS_RETRIEVED_ACTION)) {
                        Bundle extras = intent.getExtras();

                        Status smsRetrieverStatus = (Status) extras.get(SmsRetriever.EXTRA_STATUS);

                        switch (smsRetrieverStatus.getStatusCode()) {
                            case CommonStatusCodes.SUCCESS:
                                break;
                            case CommonStatusCodes.TIMEOUT:
                                break;
                        }
                    }
                }
            };

            IntentFilter intentFilter = new IntentFilter(SmsRetriever.SMS_RETRIEVED_ACTION);
            cordova.getActivity().getApplicationContext().registerReceiver(smsBroadcastReceiver, intentFilter);
            return true;
        } else {
            return this.verifySig(SMS.this.cordova.getActivity(), callback);
        }
    }

    private void startWatching() {
        SmsRetrieverClient client = SmsRetriever.getClient(cordova.getActivity().getApplicationContext());
        client.startSmsUserConsent(null);
    }

    private void stop() {
        cordova.getActivity().getApplicationContext().unregisterReceiver(smsBroadcastReceiver);
        this.smsBroadcastReceiver = null;
    }

    private String getOtpFromMessage(String message) {
        String mask = "[0-9]+";
        Pattern otpPattern = Pattern.compile(mask);
        Matcher matcher = otpPattern.matcher(message);

        if (matcher.find()) {
            return matcher.group(0);
        }

        return "Not Found";
    }

    @Override
    public void onActivityResult(int requestCode, int resultCode, Intent intent) {
        super.onActivityResult(requestCode, resultCode, intent);

        if (requestCode == REQ_USER_CONSENT) {
            if ((resultCode == Activity.RESULT_OK) && (intent != null)) {
                String message = intent.getStringExtra(SmsRetriever.EXTRA_SMS_MESSAGE);
                String otpMsg = getOtpFromMessage(message);
                PluginResult pluginResult = new PluginResult(PluginResult.Status.OK, otpMsg);
                callback.sendPluginResult(pluginResult);
            } else {
                this.startWatching();
            }
        }
    }

    private static List<String> getSigs(
        @NonNull PackageManager pm,
        @NonNull String packageName) {

        try {

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {

                PackageInfo packageInfo = pm.getPackageInfo(
                        packageName,
                        PackageManager.GET_SIGNING_CERTIFICATES
                );

                if (packageInfo == null ||
                        packageInfo.signingInfo == null) {
                    return Collections.emptyList();
                }

                Signature[] signatures;

                if (packageInfo.signingInfo.hasMultipleSigners()) {

                    signatures = packageInfo.signingInfo
                            .getApkContentsSigners();

                } else {

                    signatures = packageInfo.signingInfo
                            .getSigningCertificateHistory();
                }

                return signatureDigest(signatures);

            } else {

                @SuppressLint("PackageManagerGetSignatures")
                PackageInfo packageInfo = pm.getPackageInfo(
                        packageName,
                        PackageManager.GET_SIGNATURES
                );

                if (packageInfo == null ||
                        packageInfo.signatures == null) {
                    return Collections.emptyList();
                }

                return signatureDigest(packageInfo.signatures);
            }

        } catch (PackageManager.NameNotFoundException e) {

            return Collections.emptyList();
        }
    }

    private static String signatureDigest(Signature sig) {

        if (sig == null) {
            return null;
        }

        try {
            byte[] signature = sig.toByteArray();

            MessageDigest md = MessageDigest.getInstance("SHA-256");

            byte[] digest = md.digest(signature);

            return Base64.encodeToString(digest, Base64.NO_WRAP);

        } catch (NoSuchAlgorithmException e) {
            return null;
        }
    }

    private static List<String> signatureDigest(Signature[] sigList) {

        List<String> signaturesList = new ArrayList<>();

        if (sigList == null) {
            return signaturesList;
        }

        for (Signature signature : sigList) {

            String digest = signatureDigest(signature);

            if (digest != null && !digest.isEmpty()) {
                signaturesList.add(digest);
            }
        }

        return signaturesList;
    }

    private boolean verifySig(
        Context context,
        CallbackContext callback) {

        boolean isValid = false;

        try {

            int resourceId = context.getResources().getIdentifier(
                    "sig_val",
                    "array",
                    context.getPackageName()
            );

            if (resourceId == 0) {
                throw new SecurityException(
                        "Trusted signing certificates not configured"
                );
            }

            String[] configuredSigs = context.getResources()
                    .getStringArray(resourceId);

            Set<String> approvedSigs = new HashSet<>();

            for (String signature : configuredSigs) {

                if (signature != null && !signature.trim().isEmpty()) {
                    approvedSigs.add(signature.trim());
                }
            }

            List<String> currentSigs = getSigs(
                    context.getPackageManager(),
                    context.getPackageName()
            );

            if (currentSigs == null ||
                    currentSigs.isEmpty() ||
                    approvedSigs.isEmpty()) {

                throw new SecurityException(
                        "Signing certificate validation failed"
                );
            }

            boolean hasMultipleSigners = false;

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {

                PackageInfo packageInfo =
                        context.getPackageManager().getPackageInfo(
                                context.getPackageName(),
                                PackageManager.GET_SIGNING_CERTIFICATES
                        );

                hasMultipleSigners =
                        packageInfo.signingInfo != null &&
                        packageInfo.signingInfo.hasMultipleSigners();
            }

            if (hasMultipleSigners) {

                // Every active signer must be trusted.
                isValid = approvedSigs.containsAll(currentSigs);

            } else {

                // At least one certificate in the signing
                // lineage must match the trusted allowlist.
                for (String signature : currentSigs) {

                    if (approvedSigs.contains(signature.trim())) {
                        isValid = true;
                        break;
                    }
                }
            }

            System.out.println("CURRENT SIGNATURES: " + currentSigs);
            System.out.println("APPROVED SIGNATURES: " + approvedSigs);
            System.out.println("SIGNATURE VALIDATION: " + isValid);

        } catch (Exception e) {

            e.printStackTrace();
            isValid = false;
        }

        callback.success(isValid);

        return isValid;
    }
}
