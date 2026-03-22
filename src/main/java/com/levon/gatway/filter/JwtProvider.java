package com.levon.gatway.filter;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.List;
import java.util.Map;

@Component
public class JwtProvider {

    public static final String TEMP_TOKEN_SCOPE = "TEMP";
    public static final String ACCESS_TOKEN_SCOPE = "ACCESS";
    public static final String REFRESH_TOKEN_SCOPE = "REFRESH";

    public static final long ACCESS_TOKEN_EXPIRE_SECONDS = 24 * 3600L;
    public static final long REFRESH_TOKEN_EXPIRE_SECONDS = 7 * 24 * 3600L;
    public static final long TEMP_TOKEN_EXPIRE_SECONDS = 5 * 60L;

    private static final String SECRET = "levon_123456789012345678901234567890";
    private final SecretKey key;

    public JwtProvider() {
        this.key = Keys.hmacShaKeyFor(SECRET.getBytes(StandardCharsets.UTF_8));
    }

    // 访问令牌 - 24h
    public String generateAccessToken(Long tenantId, Long userId, String username, String scope, List<String> authorities) {
        return Jwts.builder()
                .setSubject(userId.toString())
                .claim("type", ACCESS_TOKEN_SCOPE)
                .claim("tenantId", tenantId)
                .claim("username", username)
                .claim("scope", scope)
                .claim("authorities", authorities)
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + ACCESS_TOKEN_EXPIRE_SECONDS * 1000))
                .signWith(this.key, SignatureAlgorithm.HS256)
                .compact();
    }

    // 刷新令牌 - 7天
    public String generateRefreshToken(Long tenantId, Long userId) {
        return Jwts.builder()
                .setSubject(userId.toString())
                .claim("type", REFRESH_TOKEN_SCOPE)
                .claim("tenantId", tenantId)
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + REFRESH_TOKEN_EXPIRE_SECONDS * 1000))
                .signWith(this.key, SignatureAlgorithm.HS256)
                .compact();
    }

    // 临时 Token - 5分钟
    public String generateTempToken(Long userId) {
        Map<String, Object> claims = Map.of("type", TEMP_TOKEN_SCOPE);
        return Jwts.builder()
                .setClaims(claims)
                .setSubject(userId.toString())
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + TEMP_TOKEN_EXPIRE_SECONDS * 1000))
                .signWith(this.key, SignatureAlgorithm.HS256)
                .compact();
    }

    // 解析 token
    public Claims parseToken(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(this.key)
                .build()
                .parseClaimsJws(token)
                .getBody();
    }

    public long getAccessTokenExpireSeconds() {
        return ACCESS_TOKEN_EXPIRE_SECONDS;
    }
}
