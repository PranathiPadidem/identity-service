package com.pranathi.login.service;

import com.pranathi.login.exception.InvalidCredentialsException;
import com.pranathi.login.model.RefreshToken;
import com.pranathi.login.model.User;
import com.pranathi.login.repository.RefreshTokenRepository;
import com.pranathi.login.security.JWTTokenProvider;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
@Slf4j
public class RefreshTokenService {

    private final RefreshTokenRepository refreshTokenRepository;
    private final JWTTokenProvider jwtTokenProvider;

    /**
     * Create and store refresh token
     * ✅ THIS METHOD CALLS jwtTokenProvider.generateRefreshToken()
     */
    @Transactional
    public RefreshToken createRefreshToken(User user) {
        log.debug("Creating refresh token for user: {}", user.getUsername());

        // Generate refresh token using JwtTokenProvider
        String token = jwtTokenProvider.generateRefreshToken(user.getUsername());

        long now = System.currentTimeMillis();
        long expiresAt = now + jwtTokenProvider.getRefreshTokenExpirationMs();

        // Save to database
        RefreshToken refreshToken = RefreshToken.builder()
                .token(token)
                .user(user)
                .expiresAt(expiresAt)
                .createdAt(now)
                .revoked(false)
                .build();

        return refreshTokenRepository.save(refreshToken);
    }

    /**
     * Verify refresh token and return it
     */
    @Transactional(readOnly = true)
    public RefreshToken verifyRefreshToken(String token) {
        log.debug("Verifying refresh token");

        // Find token in database
        RefreshToken refreshToken = refreshTokenRepository.findByToken(token)
                .orElseThrow(() -> new InvalidCredentialsException("Invalid refresh token"));

        // Check if revoked
        if (refreshToken.getRevoked()) {
            throw new InvalidCredentialsException("Refresh token has been revoked");
        }

        // Check if expired
        if (refreshToken.isExpired()) {
            throw new InvalidCredentialsException("Refresh token has expired");
        }

        // Validate JWT signature
        if (!jwtTokenProvider.validateToken(token)) {
            throw new InvalidCredentialsException("Invalid refresh token signature");
        }

        return refreshToken;
    }

    /**
     * Revoke refresh token
     */
    @Transactional
    public void revokeRefreshToken(String token) {
        log.info("Revoking refresh token");

        refreshTokenRepository.findByToken(token)
                .ifPresent(refreshToken -> {
                    refreshToken.setRevoked(true);
                    refreshTokenRepository.save(refreshToken);
                });
    }

    /**
     * Revoke all refresh tokens for a user
     */
    @Transactional
    public void revokeAllUserTokens(User user) {
        log.info("Revoking all refresh tokens for user: {}", user.getUsername());

        refreshTokenRepository.findByUser(user)
                .forEach(token -> {
                    token.setRevoked(true);
                    refreshTokenRepository.save(token);
                });
    }

    /**
     * Delete expired tokens (cleanup job)
     * Runs every day at 3 AM
     */
    @Scheduled(cron = "0 0 3 * * *")
    @Transactional
    public void deleteExpiredTokens() {
        long now = System.currentTimeMillis();
        log.info("Deleting expired refresh tokens");
        refreshTokenRepository.deleteByExpiresAtLessThan(now);
    }
}