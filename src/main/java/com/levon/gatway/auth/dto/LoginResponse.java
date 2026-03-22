package com.levon.gatway.auth.dto;

import lombok.Data;

@Data
public class LoginResponse {

    private String accessToken;

    private String refreshToken;

    private Long tenantId;

    private String tenantName;

    private Long userId;

    private String username;

    private Long expiresIn;
}
