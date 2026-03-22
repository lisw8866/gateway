package com.levon.gatway.auth.dto;

import lombok.Data;

@Data
public class TenantLoginRequest {

    private Long tenantId;

    private String username;

    private String password;
}
