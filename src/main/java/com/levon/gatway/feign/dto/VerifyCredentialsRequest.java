package com.levon.gatway.feign.dto;

import lombok.Data;

@Data
public class VerifyCredentialsRequest {

    private String username;

    private String password;
}
