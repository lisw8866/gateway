package com.levon.gatway.filter;

import io.jsonwebtoken.Claims;
import lombok.extern.slf4j.Slf4j;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;

@Component
@Slf4j
public class AuthGlobalFilter implements GlobalFilter, Ordered {

    private final JwtProvider jwtProvider;
    private final AntPathMatcher pathMatcher = new AntPathMatcher();

    private static final List<String> WHITELIST = List.of(
            "/iam/auth/login",
            "/iam/auth/login-temp",
            "/iam/auth/register",
            "/iam/auth/forgot-password",
            "/iam/auth/reset-password",
            "/iam/auth/captcha/send",
            "/iam/auth/refresh-token",
            "/iam/swagger-ui.html",
            "/iam/swagger-ui/**",
            "/iam/v3/api-docs/**",
            "/iam/v3/api-docs.yaml",
            "/iam/swagger-resources/**",
            "/iam/webjars/**"
    );

    public AuthGlobalFilter(JwtProvider jwtProvider) {
        this.jwtProvider = jwtProvider;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        String path = request.getURI().getPath();

        // 白名单直接放行
        if (isWhitelisted(path)) {
            return chain.filter(exchange);
        }

        // 禁止外部访问内部接口
        if (pathMatcher.match("/iam/internal/**", path)) {
            return forbidden(exchange, "Access denied");
        }

        // 提取 Authorization header
        String authHeader = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            return unauthorized(exchange, "Missing or invalid Authorization header");
        }

        String token = authHeader.substring(7);

        // 解析并验证 JWT
        Claims claims;
        try {
            claims = jwtProvider.parseToken(token);
        } catch (Exception e) {
            log.warn("JWT validation failed: {}", e.getMessage());
            return unauthorized(exchange, "Invalid or expired token");
        }

        String tokenType = claims.get("type", String.class);
        String userId = claims.getSubject();

        // 构建下游请求 Header
        ServerHttpRequest mutatedRequest = request.mutate()
                .headers(headers -> {
                    // 清除外部传入的信任 Header（防伪造）
                    headers.remove(HttpHeaders.AUTHORIZATION);
                    headers.remove("X-User-Id");
                    headers.remove("X-Tenant-Id");
                    headers.remove("X-Username");
                    headers.remove("X-Auth-Scope");
                    headers.remove("X-User-Authorities");
                    headers.remove("X-User-Permissions");

                    // 设置验证后的 Header
                    headers.set("X-User-Id", userId);

                    if ("ACCESS".equals(tokenType)) {
                        Object tenantId = claims.get("tenantId");
                        if (tenantId != null) {
                            headers.set("X-Tenant-Id", tenantId.toString());
                        }
                        String username = claims.get("username", String.class);
                        if (username != null) {
                            headers.set("X-Username", username);
                        }
                        String scope = claims.get("scope", String.class);
                        if (scope != null) {
                            headers.set("X-Auth-Scope", scope);
                        }
                        @SuppressWarnings("unchecked")
                        List<String> authorities = claims.get("authorities", List.class);
                        // 兼容旧 token（authorities 为空时回退到 roles）
                        if (authorities == null) {
                            authorities = claims.get("roles", List.class);
                        }
                        if (authorities != null && !authorities.isEmpty()) {
                            String encoded = URLEncoder.encode(String.join(",", authorities), StandardCharsets.UTF_8);
                            headers.set("X-User-Authorities", encoded);
                        }
                        @SuppressWarnings("unchecked")
                        List<String> permissions = claims.get("permissions", List.class);
                        if (permissions != null && !permissions.isEmpty()) {
                            String encodedPerms = URLEncoder.encode(String.join(",", permissions), StandardCharsets.UTF_8);
                            headers.set("X-User-Permissions", encodedPerms);
                        }
                    } else if ("TEMP".equals(tokenType)) {
                        headers.set("X-Auth-Scope", "TEMP");
                        headers.set("X-User-Authorities",
                                URLEncoder.encode("ROLE_TEMP_USER", StandardCharsets.UTF_8));
                    } else {
                        log.warn("Unknown token type: {}", tokenType);
                    }
                })
                .build();

        return chain.filter(exchange.mutate().request(mutatedRequest).build());
    }

    private boolean isWhitelisted(String path) {
        return WHITELIST.stream().anyMatch(pattern -> pathMatcher.match(pattern, path));
    }

    private Mono<Void> unauthorized(ServerWebExchange exchange, String message) {
        return errorResponse(exchange, HttpStatus.UNAUTHORIZED, 401, message);
    }

    private Mono<Void> forbidden(ServerWebExchange exchange, String message) {
        return errorResponse(exchange, HttpStatus.FORBIDDEN, 403, message);
    }

    private Mono<Void> errorResponse(ServerWebExchange exchange, HttpStatus status, int code, String message) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(status);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        String body = "{\"code\":" + code + ",\"message\":\"" + message + "\"}";
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        return response.writeWith(Mono.just(response.bufferFactory().wrap(bytes)));
    }

    @Override
    public int getOrder() {
        return -100;
    }
}
