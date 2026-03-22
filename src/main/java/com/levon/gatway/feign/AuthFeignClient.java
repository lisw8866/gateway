package com.levon.gatway.feign;

import com.levon.gatway.auth.dto.AuthCurrentResponse;
import com.levon.gatway.auth.dto.ChangePasswordRequest;
import com.levon.gatway.auth.dto.UserRegisterRequest;
import com.levon.gatway.feign.dto.TenantUserDetailDTO;
import com.levon.gatway.feign.dto.VerifyCredentialsRequest;
import com.levon.gatway.feign.dto.VerifyCredentialsResponse;
import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@FeignClient(name = "authorized", path = "/internal/auth")
public interface AuthFeignClient {

    @PostMapping("/verify-credentials")
    VerifyCredentialsResponse verifyCredentials(@RequestBody VerifyCredentialsRequest request);

    @GetMapping("/users/{userId}/tenants")
    List<TenantUserDetailDTO> getUserTenants(@PathVariable("userId") Long userId);

    @GetMapping("/users/{userId}/tenants/{tenantId}/detail")
    TenantUserDetailDTO getTenantDetail(@PathVariable("userId") Long userId,
                                        @PathVariable("tenantId") Long tenantId);

    @GetMapping("/users/{userId}/tenants/{tenantId}/authorities")
    List<String> getAuthorities(@PathVariable("userId") Long userId,
                                @PathVariable("tenantId") Long tenantId);

    @GetMapping("/current")
    AuthCurrentResponse getCurrentInfo(@RequestParam("tenantId") Long tenantId,
                                       @RequestParam("userId") Long userId);

    @PostMapping("/register")
    void register(@RequestBody UserRegisterRequest request);

    @PutMapping("/users/{userId}/tenants/{tenantId}/change-password")
    void changePassword(@PathVariable("userId") Long userId,
                        @PathVariable("tenantId") Long tenantId,
                        @RequestBody ChangePasswordRequest request);
}
