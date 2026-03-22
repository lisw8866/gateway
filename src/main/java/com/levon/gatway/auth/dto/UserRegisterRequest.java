package com.levon.gatway.auth.dto;

import lombok.Data;

@Data
public class UserRegisterRequest {

    private String username;

    private String email;

    private String phone;

    private String password;
}
