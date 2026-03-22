package com.levon.gatway.auth;

import com.levon.gatway.auth.dto.*;
import com.levon.gatway.exception.BusinessException;
import com.levon.gatway.feign.AuthFeignClient;
import com.levon.gatway.feign.dto.TenantUserDetailDTO;
import com.levon.gatway.feign.dto.VerifyCredentialsRequest;
import com.levon.gatway.feign.dto.VerifyCredentialsResponse;
import com.levon.gatway.filter.JwtProvider;
import io.jsonwebtoken.Claims;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Lazy;
import org.springframework.http.HttpHeaders;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@Slf4j
@RestController
@RequestMapping("/auth")
public class AuthController {

    private final AuthFeignClient authFeignClient;
    private final JwtProvider jwtProvider;

    public AuthController(@Lazy AuthFeignClient authFeignClient, JwtProvider jwtProvider) {
        this.authFeignClient = authFeignClient;
        this.jwtProvider = jwtProvider;
    }

    @PostMapping("/login")
    public LoginResponse login(@RequestBody TenantLoginRequest request) {
        VerifyCredentialsRequest verifyReq = new VerifyCredentialsRequest();
        verifyReq.setUsername(request.getUsername());
        verifyReq.setPassword(request.getPassword());
        VerifyCredentialsResponse verifyResp = authFeignClient.verifyCredentials(verifyReq);
        Long userId = verifyResp.getUserId();

        TenantUserDetailDTO vo = authFeignClient.getTenantDetail(userId, request.getTenantId());
        if (vo == null) {
            throw new BusinessException(403, "用户不属于该租户");
        }

        List<String> authorities = authFeignClient.getAuthorities(userId, request.getTenantId());
        String scope = resolveScope(vo.getTenantType());

        String accessToken = jwtProvider.generateAccessToken(request.getTenantId(), userId, vo.getUsername(), scope, authorities);
        String refreshToken = jwtProvider.generateRefreshToken(request.getTenantId(), userId);

        return buildLoginResponse(accessToken, refreshToken, vo);
    }

    @PostMapping("/login-temp")
    public LoginTempResponse loginTemp(@RequestBody LoginRequest request) {
        VerifyCredentialsRequest verifyReq = new VerifyCredentialsRequest();
        verifyReq.setUsername(request.getUsername());
        verifyReq.setPassword(request.getPassword());
        VerifyCredentialsResponse verifyResp = authFeignClient.verifyCredentials(verifyReq);
        Long userId = verifyResp.getUserId();

        List<TenantUserDetailDTO> tenants = authFeignClient.getUserTenants(userId);
        List<LoginTempResponse.TenantOption> tenantOptions = tenants.stream().map(t -> {
            LoginTempResponse.TenantOption option = new LoginTempResponse.TenantOption();
            option.setTenantId(t.getTenantId());
            option.setTenantName(t.getTenantName());
            option.setUsername(t.getUsername());
            return option;
        }).toList();

        LoginTempResponse response = new LoginTempResponse();
        response.setTempToken(jwtProvider.generateTempToken(userId));
        response.setTenants(tenantOptions);
        return response;
    }

    @PostMapping("/select-tenant")
    public LoginResponse selectTenant(HttpServletRequest request, @RequestBody SelectTenantRequest body) {
        Claims claims = extractAndValidateToken(request, JwtProvider.TEMP_TOKEN_SCOPE);
        Long userId = Long.valueOf(claims.getSubject());
        Long tenantId = body.getTenantId();

        TenantUserDetailDTO vo = authFeignClient.getTenantDetail(userId, tenantId);
        if (vo == null) {
            throw new BusinessException(403, "用户不属于该租户");
        }

        List<String> authorities = authFeignClient.getAuthorities(userId, tenantId);
        String scope = resolveScope(vo.getTenantType());

        String accessToken = jwtProvider.generateAccessToken(tenantId, userId, vo.getUsername(), scope, authorities);
        String refreshToken = jwtProvider.generateRefreshToken(tenantId, userId);

        return buildLoginResponse(accessToken, refreshToken, vo);
    }

    @PostMapping("/register")
    public void register(@RequestBody UserRegisterRequest request) {
        authFeignClient.register(request);
    }

    @PostMapping("/refresh-token")
    public LoginResponse refreshToken(@RequestBody RefreshTokenRequest request) {
        Claims claims;
        try {
            claims = jwtProvider.parseToken(request.getRefreshToken());
        } catch (Exception e) {
            throw new BusinessException(5013, "RefreshToken已过期或无效");
        }
        String type = claims.get("type", String.class);
        if (!JwtProvider.REFRESH_TOKEN_SCOPE.equals(type)) {
            throw new BusinessException(5013, "RefreshToken已过期或无效");
        }
        Long userId = Long.valueOf(claims.getSubject());
        Long tenantId = claims.get("tenantId", Long.class);

        TenantUserDetailDTO vo = authFeignClient.getTenantDetail(userId, tenantId);
        if (vo == null) {
            throw new BusinessException(5013, "RefreshToken已过期或无效");
        }

        List<String> authorities = authFeignClient.getAuthorities(userId, tenantId);
        String scope = resolveScope(vo.getTenantType());

        String newAccessToken = jwtProvider.generateAccessToken(tenantId, userId, vo.getUsername(), scope, authorities);

        LoginResponse response = new LoginResponse();
        response.setAccessToken(newAccessToken);
        response.setRefreshToken(request.getRefreshToken());
        response.setTenantId(vo.getTenantId());
        response.setTenantName(vo.getTenantName());
        response.setUserId(vo.getId());
        response.setUsername(vo.getUsername());
        response.setExpiresIn(jwtProvider.getAccessTokenExpireSeconds());
        return response;
    }

    @GetMapping("/current")
    public AuthCurrentResponse getCurrentLoginUser(HttpServletRequest request) {
        Claims claims = extractAndValidateToken(request, JwtProvider.ACCESS_TOKEN_SCOPE);
        Long userId = Long.valueOf(claims.getSubject());
        Long tenantId = claims.get("tenantId", Long.class);
        return authFeignClient.getCurrentInfo(tenantId, userId);
    }

    @PutMapping("/change-password")
    public void changePassword(HttpServletRequest request, @RequestBody ChangePasswordRequest body) {
        Claims claims = extractAndValidateToken(request, JwtProvider.ACCESS_TOKEN_SCOPE);
        Long userId = Long.valueOf(claims.getSubject());
        Long tenantId = claims.get("tenantId", Long.class);
        authFeignClient.changePassword(userId, tenantId, body);
    }

    @PostMapping("/logout")
    public void logout() {
        // 可选：如果需要清除服务端状态，在这里实现
    }

    // ===== 私有方法 =====

    private Claims extractAndValidateToken(HttpServletRequest request, String expectedType) {
        String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            throw new BusinessException(401, "Missing or invalid Authorization header");
        }
        String token = authHeader.substring(7);
        Claims claims;
        try {
            claims = jwtProvider.parseToken(token);
        } catch (Exception e) {
            throw new BusinessException(401, "Invalid or expired token");
        }
        String type = claims.get("type", String.class);
        if (!expectedType.equals(type)) {
            throw new BusinessException(401, "Invalid token type");
        }
        return claims;
    }

    private String resolveScope(Integer tenantType) {
        return switch (tenantType) {
            case 0 -> AuthScope.PLATFORM.getCode();
            case 2 -> AuthScope.TENANT.getCode();
            case 1 -> AuthScope.PERSONAL.getCode();
            default -> throw new BusinessException(500, "Unknown tenant type: " + tenantType);
        };
    }

    private LoginResponse buildLoginResponse(String accessToken, String refreshToken, TenantUserDetailDTO vo) {
        LoginResponse response = new LoginResponse();
        response.setAccessToken(accessToken);
        response.setRefreshToken(refreshToken);
        response.setTenantId(vo.getTenantId());
        response.setTenantName(vo.getTenantName());
        response.setUserId(vo.getId());
        response.setUsername(vo.getUsername());
        response.setExpiresIn(jwtProvider.getAccessTokenExpireSeconds());
        return response;
    }
}