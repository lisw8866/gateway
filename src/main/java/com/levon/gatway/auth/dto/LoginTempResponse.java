package com.levon.gatway.auth.dto;

import lombok.Data;

import java.util.List;

@Data
public class LoginTempResponse {

    private String tempToken;

    private List<TenantOption> tenants;

    @Data
    public static class TenantOption {

        private Long tenantId;

        private String tenantName;

        private String username;
    }
}
