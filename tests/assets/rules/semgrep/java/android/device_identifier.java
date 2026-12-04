package com.myapp;

import android.content.Context;
import android.telephony.TelephonyManager;

public class DeviceIdentifier {

    private final TelephonyManager telephonyManager;

    public DeviceIdentifier(Context context) {
        telephonyManager = (TelephonyManager) context.getSystemService(
                Context.TELEPHONY_SERVICE);
    }

    public String collectImei() {
        // ruleid:android_device_identifier
        return telephonyManager.getDeviceId();
    }

    public String collectImeiSlot() {
        // ruleid:android_device_identifier
        return telephonyManager.getImei(0);
    }

    public String collectMeid() {
        // ruleid:android_device_identifier
        return telephonyManager.getMeid();
    }

    public String collectImsi() {
        // ruleid:android_device_identifier
        return telephonyManager.getSubscriberId();
    }

    public String collectIccid() {
        // ruleid:android_device_identifier
        return telephonyManager.getSimSerialNumber();
    }

    public String collectPhoneNumber() {
        // ruleid:android_device_identifier
        String number = telephonyManager.getLine1Number();
        return number;
    }

    public String collectDeviceIdStatement() {
        // ruleid:android_device_identifier
        telephonyManager.getDeviceId();
        return null;
    }

    public int getPhoneType() {
        return telephonyManager.getPhoneType();
    }
}
