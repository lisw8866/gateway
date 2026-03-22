package com.levon.gatway.auth;

import lombok.Getter;

import java.util.Arrays;
import java.util.Objects;

@Getter
public enum AuthScope {
    TEMP("TEMP"),
    PLATFORM("PLATFORM"),
    TENANT("TENANT"),
    PERSONAL("PERSONAL");

    private final String code;

    AuthScope(String code) {
        this.code = code;
    }

    public static AuthScope of(String code) {
        return Arrays.stream(values()).filter(s -> Objects.equals(s.code, code)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unknown auth scope code: " + code));
    }
}
