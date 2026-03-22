package com.levon.gatway.feign.dto;

import lombok.Data;

@Data
public class TenantUserDetailDTO {

    private Long id;

    private Long tenantId;

    private String tenantName;

    private Integer tenantType;

    private String username;

    private String email;

    private String phone;

    private Integer userTenantStatus;
}
