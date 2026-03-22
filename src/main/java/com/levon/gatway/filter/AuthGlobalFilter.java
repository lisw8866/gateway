package com.levon.gatway.filter;

import io.jsonwebtoken.Claims;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;

@Component
@Slf4j
@Order(-100)
public class AuthGlobalFilter extends OncePerRequestFilter {

    private final JwtProvider jwtProvider;
    private final AntPathMatcher pathMatcher = new AntPathMatcher();

    private static final List<String> WHITELIST = List.of(
            "/test",
            "/auth/login",
            "/auth/login-temp",
            "/auth/register",
            "/auth/forgot-password",
            "/auth/reset-password",
            "/auth/captcha/send",
            "/auth/refresh-token"
    );

    public AuthGlobalFilter(JwtProvider jwtProvider) {
        this.jwtProvider = jwtProvider;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        String path = request.getRequestURI();

        // 白名单直接放行
        if (isWhitelisted(path)) {
            filterChain.doFilter(request, response);
            return;
        }

        // 禁止外部访问内部接口
        if (pathMatcher.match("/iam/internal/**", path)) {
            sendErrorResponse(response, 403, "Access denied");
            return;
        }

        // 提取 Authorization header
        String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            sendErrorResponse(response, 401, "Missing or invalid Authorization header");
            return;
        }

        String token = authHeader.substring(7);

        // 解析并验证 JWT
        Claims claims;
        try {
            claims = jwtProvider.parseToken(token);
        } catch (Exception e) {
            log.warn("JWT validation failed: {}", e.getMessage());
            sendErrorResponse(response, 401, "Invalid or expired token");
            return;
        }

        String tokenType = claims.get("type", String.class);
        String userId = claims.getSubject();

        // 构建下游请求 Header
        Map<String, String> extraHeaders = new LinkedHashMap<>();
        extraHeaders.put("X-User-Id", userId);

        if ("ACCESS".equals(tokenType)) {
            Object tenantId = claims.get("tenantId");
            if (tenantId != null) {
                extraHeaders.put("X-Tenant-Id", tenantId.toString());
            }
            String username = claims.get("username", String.class);
            if (username != null) {
                extraHeaders.put("X-Username", username);
            }
            String scope = claims.get("scope", String.class);
            if (scope != null) {
                extraHeaders.put("X-Auth-Scope", scope);
            }
            @SuppressWarnings("unchecked")
            List<String> authorities = claims.get("authorities", List.class);
            if (authorities == null) {
                authorities = claims.get("roles", List.class);
            }
            if (authorities != null && !authorities.isEmpty()) {
                String encoded = URLEncoder.encode(String.join(",", authorities), StandardCharsets.UTF_8);
                extraHeaders.put("X-User-Authorities", encoded);
            }
            @SuppressWarnings("unchecked")
            List<String> permissions = claims.get("permissions", List.class);
            if (permissions != null && !permissions.isEmpty()) {
                String encodedPerms = URLEncoder.encode(String.join(",", permissions), StandardCharsets.UTF_8);
                extraHeaders.put("X-User-Permissions", encodedPerms);
            }
        } else if ("TEMP".equals(tokenType)) {
            extraHeaders.put("X-Auth-Scope", "TEMP");
            extraHeaders.put("X-User-Authorities",
                    URLEncoder.encode("ROLE_TEMP_USER", StandardCharsets.UTF_8));
        } else {
            log.warn("Unknown token type: {}", tokenType);
        }

        // 用 wrapper 覆盖/添加 header，同时移除外部传入的信任 header
        filterChain.doFilter(new HeaderOverrideRequestWrapper(request, extraHeaders), response);
    }

    private boolean isWhitelisted(String path) {
        return WHITELIST.stream().anyMatch(pattern -> pathMatcher.match(pattern, path));
    }

    private void sendErrorResponse(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        String body = "{\"code\":" + status + ",\"message\":\"" + message + "\"}";
        response.getWriter().write(body);
    }

    /**
     * 包装请求：移除外部传入的信任 Header，替换为网关验证后的值。
     */
    private static class HeaderOverrideRequestWrapper extends HttpServletRequestWrapper {

        private static final Set<String> TRUSTED_HEADERS = Set.of(
                "x-user-id", "x-tenant-id", "x-username",
                "x-auth-scope", "x-user-authorities", "x-user-permissions"
        );

        private final Map<String, String> extraHeaders;

        HeaderOverrideRequestWrapper(HttpServletRequest request, Map<String, String> extraHeaders) {
            super(request);
            this.extraHeaders = extraHeaders;
        }

        @Override
        public String getHeader(String name) {
            // 如果是受信 header，优先返回网关设置的值，否则返回 null（相当于移除）
            if (TRUSTED_HEADERS.contains(name.toLowerCase())) {
                return extraHeaders.get(name);
            }
            return super.getHeader(name);
        }

        @Override
        public Enumeration<String> getHeaders(String name) {
            if (TRUSTED_HEADERS.contains(name.toLowerCase())) {
                String value = extraHeaders.get(name);
                if (value != null) {
                    return Collections.enumeration(List.of(value));
                }
                return Collections.emptyEnumeration();
            }
            return super.getHeaders(name);
        }

        @Override
        public Enumeration<String> getHeaderNames() {
            Set<String> names = new LinkedHashSet<>();
            Enumeration<String> original = super.getHeaderNames();
            while (original.hasMoreElements()) {
                String name = original.nextElement();
                if (!TRUSTED_HEADERS.contains(name.toLowerCase())) {
                    names.add(name);
                }
            }
            names.addAll(extraHeaders.keySet());
            return Collections.enumeration(names);
        }
    }
}
