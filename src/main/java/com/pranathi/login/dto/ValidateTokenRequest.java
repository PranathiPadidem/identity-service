package com.pranathi.login.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Request DTO for token validation endpoint
 *
 * Used by: POST /api/auth/validate
 *
 * Purpose:
 * - Other services (Order Service, Inventory Service) can validate JWT tokens
 * - Frontend can check if token is still valid before making requests
 * - Verify token authenticity without parsing it client-side
 */
@Data
@AllArgsConstructor
@NoArgsConstructor
public class ValidateTokenRequest {

    /**
     * JWT token to validate (access token OR refresh token)
     */
    @NotBlank(message = "Token cannot be blank")
    private String token;
}