package com.pranathi.login.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@AllArgsConstructor
@NoArgsConstructor
public class AuthResponse {
    private String accessToken;
    private String refreshToken;
    private String tokenType = "Bearer";
    private String username;
    private String email;
    private String fullName;
    private String profilePictureUrl;
    private String role;
    private String authProvider;
    private long accessTokenExpiresIn;
    private long refreshTokenExpiresIn;

}
