package com.levon.gatway.internal;

import com.levon.gatway.filter.JwtProvider;
import io.jsonwebtoken.Claims;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.Map;

/**
 * 内部接口 —— 供下游服务通过 Feign 调用，用于 Token 解析
 */
@RestController
@RequestMapping("/internal/token")
public class InternalTokenController {

    private final JwtProvider jwtProvider;

    public InternalTokenController(JwtProvider jwtProvider) {
        this.jwtProvider = jwtProvider;
    }

    @GetMapping("/parse")
    public Map<String, Object> parseToken(@RequestParam String token) {
        Claims claims = jwtProvider.parseToken(token);
        Map<String, Object> result = new HashMap<>(claims);
        result.put("userId", claims.getSubject());
        return result;
    }
}
