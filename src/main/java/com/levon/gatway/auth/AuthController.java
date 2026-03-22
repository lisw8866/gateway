package com.levon.gatway.auth;

import com.levon.gatway.auth.dto.*;
import com.levon.gatway.exception.BusinessException;
import com.levon.gatway.feign.AuthFeignClient;
import com.levon.gatway.feign.dto.TenantUserDetailDTO;
import com.levon.gatway.feign.dto.VerifyCredentialsRequest;
import com.levon.gatway.feign.dto.VerifyCredentialsResponse;
import com.levon.gatway.filter.JwtProvider;
import io.jsonwebtoken.Claims;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.List;

@Slf4j
@RestController
@RequestMapping("/iam/auth")
public class AuthController {

    private final AuthFeignClient authFeignClient;
    private final JwtProvider jwtProvider;

    public AuthController(AuthFeignClient authFeignClient, JwtProvider jwtProvider) {
        this.authFeignClient = authFeignClient;
        this.jwtProvider = jwtProvider;
    }

    @PostMapping("/login")
    public Mono<LoginResponse> login(@RequestBody TenantLoginRequest request) {
        return Mono.fromCallable(() -> {
            // 1. 远程验证凭证
            VerifyCredentialsRequest verifyReq = new VerifyCredentialsRequest();
            verifyReq.setUsername(request.getUsername());
            verifyReq.setPassword(request.getPassword());
            VerifyCredentialsResponse verifyResp = authFeignClient.verifyCredentials(verifyReq);
            Long userId = verifyResp.getUserId();

            // 2. 查询租户详情
            TenantUserDetailDTO vo = authFeignClient.getTenantDetail(userId, request.getTenantId());
            if (vo == null) {
                throw new BusinessException(403, "用户不属于该租户");
            }

            // 3. 查询权限列表
            List<String> authorities = authFeignClient.getAuthorities(userId, request.getTenantId());
            String scope = resolveScope(vo.getTenantType());

            // 4. 生成 Token
            String accessToken = jwtProvider.generateAccessToken(request.getTenantId(), userId, vo.getUsername(), scope, authorities);
            String refreshToken = jwtProvider.generateRefreshToken(request.getTenantId(), userId);

            return buildLoginResponse(accessToken, refreshToken, vo);
        }).subscribeOn(Schedulers.boundedElastic());
    }

    @PostMapping("/login-temp")
    public Mono<LoginTempResponse> loginTemp(@RequestBody LoginRequest request) {
        return Mono.fromCallable(() -> {
            // 1. 远程验证凭证
            VerifyCredentialsRequest verifyReq = new VerifyCredentialsRequest();
            verifyReq.setUsername(request.getUsername());
            verifyReq.setPassword(request.getPassword());
            VerifyCredentialsResponse verifyResp = authFeignClient.verifyCredentials(verifyReq);
            Long userId = verifyResp.getUserId();

            // 2. 查询用户关联的租户列表
            List<TenantUserDetailDTO> tenants = authFeignClient.getUserTenants(userId);
            List<LoginTempResponse.TenantOption> tenantOptions = tenants.stream().map(t -> {
                LoginTempResponse.TenantOption option = new LoginTempResponse.TenantOption();
                option.setTenantId(t.getTenantId());
                option.setTenantName(t.getTenantName());
                option.setUsername(t.getUsername());
                return option;
            }).toList();

            // 3. 生成临时 Token
            LoginTempResponse response = new LoginTempResponse();
            response.setTempToken(jwtProvider.generateTempToken(userId));
            response.setTenants(tenantOptions);
            return response;
        }).subscribeOn(Schedulers.boundedElastic());
    }

    @PostMapping("/select-tenant")
    public Mono<LoginResponse> selectTenant(ServerHttpRequest request, @RequestBody SelectTenantRequest body) {
        return Mono.fromCallable(() -> {
            // 1. 从 Authorization 中解析临时 Token
            Claims claims = extractAndValidateToken(request, JwtProvider.TEMP_TOKEN_SCOPE);
            Long userId = Long.valueOf(claims.getSubject());
            Long tenantId = body.getTenantId();

            // 2. 查询租户详情
            TenantUserDetailDTO vo = authFeignClient.getTenantDetail(userId, tenantId);
            if (vo == null) {
                throw new BusinessException(403, "用户不属于该租户");
            }

            // 3. 查询权限列表
            List<String> authorities = authFeignClient.getAuthorities(userId, tenantId);
            String scope = resolveScope(vo.getTenantType());

            // 4. 生成 Token
            String accessToken = jwtProvider.generateAccessToken(tenantId, userId, vo.getUsername(), scope, authorities);
            String refreshToken = jwtProvider.generateRefreshToken(tenantId, userId);

            return buildLoginResponse(accessToken, refreshToken, vo);
        }).subscribeOn(Schedulers.boundedElastic());
    }

    @PostMapping("/register")
    public Mono<Void> register(@RequestBody UserRegisterRequest request) {
        return Mono.fromCallable(() -> {
            authFeignClient.register(request);
            return null;
        }).subscribeOn(Schedulers.boundedElastic()).then();
    }

    @PostMapping("/refresh-token")
    public Mono<LoginResponse> refreshToken(@RequestBody RefreshTokenRequest request) {
        return Mono.fromCallable(() -> {
            // 1. 解析并验证 Refresh Token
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

            // 2. 查询租户详情
            TenantUserDetailDTO vo = authFeignClient.getTenantDetail(userId, tenantId);
            if (vo == null) {
                throw new BusinessException(5013, "RefreshToken已过期或无效");
            }

            // 3. 查询权限列表
            List<String> authorities = authFeignClient.getAuthorities(userId, tenantId);
            String scope = resolveScope(vo.getTenantType());

            // 4. 生成新的 Access Token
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
        }).subscribeOn(Schedulers.boundedElastic());
    }

    @GetMapping("/current")
    public Mono<AuthCurrentResponse> getCurrentLoginUser(ServerHttpRequest request) {
        return Mono.fromCallable(() -> {
            Claims claims = extractAndValidateToken(request, JwtProvider.ACCESS_TOKEN_SCOPE);
            Long userId = Long.valueOf(claims.getSubject());
            Long tenantId = claims.get("tenantId", Long.class);
            return authFeignClient.getCurrentInfo(tenantId, userId);
        }).subscribeOn(Schedulers.boundedElastic());
    }

    @PutMapping("/change-password")
    public Mono<Void> changePassword(ServerHttpRequest request, @RequestBody ChangePasswordRequest body) {
        return Mono.fromCallable(() -> {
            Claims claims = extractAndValidateToken(request, JwtProvider.ACCESS_TOKEN_SCOPE);
            Long userId = Long.valueOf(claims.getSubject());
            Long tenantId = claims.get("tenantId", Long.class);
            authFeignClient.changePassword(userId, tenantId, body);
            return null;
        }).subscribeOn(Schedulers.boundedElastic()).then();
    }

    @PostMapping("/logout")
    public Mono<Void> logout() {
        // 当前阶段：仅客户端侧清理
        // 目标阶段：将 AccessToken 加入 Redis 黑名单
        return Mono.empty();
    }

    // ===== 私有方法 =====

    private Claims extractAndValidateToken(ServerHttpRequest request, String expectedType) {
        String authHeader = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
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
