package com.pranathi.login.security;

import com.pranathi.login.dto.AuthResponse;
import com.pranathi.login.model.AuthProvider;
import com.pranathi.login.service.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.IOException;
import java.util.Map;

/**
 * Handles successful OAuth2 authentication (Google/GitHub)
 *
 * Flow:
 * 1. User clicks "Login with Google/GitHub"
 * 2. Redirected to OAuth2 provider (Google/GitHub)
 * 3. User authorizes the app
 * 4. OAuth2 provider redirects back with user info
 * 5. This handler processes the callback
 * 6. Generates JWT tokens
 * 7. Redirects to frontend with tokens
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class OAuth2AuthenticationSuccessHandler extends SimpleUrlAuthenticationSuccessHandler {

    private final AuthService authService;

    @Value("${frontend.url:http://localhost:4200}")
    private String frontendUrl;

    /**
     * Called when OAuth2 authentication succeeds
     */
    @Override
    public void onAuthenticationSuccess(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication) throws IOException {

        log.info("OAuth2 authentication successful");

        // Get OAuth2 user information
        OAuth2User oAuth2User = (OAuth2User) authentication.getPrincipal();

        log.debug("OAuth2 user attributes: {}", oAuth2User.getAttributes());

        // Determine which OAuth2 provider (Google/GitHub)
        AuthProvider provider = determineProvider(request);

        log.info("OAuth2 provider: {}", provider);

        // Extract user information based on provider
        String email = extractEmail(oAuth2User, provider);
        String fullName = extractFullName(oAuth2User, provider);
        String providerUserId = extractProviderUserId(oAuth2User, provider);
        String profilePictureUrl = extractProfilePictureUrl(oAuth2User, provider);

        // Validate required fields
        if (email == null || email.isEmpty()) {
            log.error("Email not provided by OAuth2 provider: {}", provider);
            handleAuthenticationFailure(response, "Email not provided by OAuth2 provider");
            return;
        }

        log.info("Processing OAuth2 user - Email: {}, Provider: {}", email, provider);

        try {
            // Process OAuth2 user and generate JWT tokens
            AuthResponse authResponse = authService.processOAuth2User(
                    email,
                    fullName,
                    providerUserId,
                    provider,
                    profilePictureUrl
            );

            log.info("JWT tokens generated for OAuth2 user: {}", authResponse.getUsername());

            // Redirect to frontend with tokens
            redirectToFrontendWithTokens(request, response, authResponse);

        } catch (Exception e) {
            log.error("Error processing OAuth2 authentication", e);
            handleAuthenticationFailure(response, "Authentication processing failed");
        }
    }

    /**
     * Redirect to frontend with JWT tokens in URL parameters
     */
    private void redirectToFrontendWithTokens(
            HttpServletRequest request,
            HttpServletResponse response,
            AuthResponse authResponse) throws IOException {

        // Build redirect URL with tokens as query parameters
        String targetUrl = UriComponentsBuilder.fromUriString(frontendUrl + "/oauth2/redirect")
                .queryParam("accessToken", authResponse.getAccessToken())
                .queryParam("refreshToken", authResponse.getRefreshToken())
                .queryParam("username", authResponse.getUsername())
                .queryParam("email", authResponse.getEmail())
                .queryParam("expiresIn", authResponse.getAccessTokenExpiresIn())
                .build()
                .toUriString();

        log.info("Redirecting to frontend: {}", frontendUrl + "/oauth2/redirect");

        // Perform redirect
        getRedirectStrategy().sendRedirect(request, response, targetUrl);
    }

    /**
     * Handle authentication failure
     */
    private void handleAuthenticationFailure(
            HttpServletResponse response,
            String errorMessage) throws IOException {

        log.error("OAuth2 authentication failed: {}", errorMessage);

        // Redirect to frontend error page
        String errorUrl = UriComponentsBuilder.fromUriString(frontendUrl + "/login")
                .queryParam("error", "oauth2_failed")
                .queryParam("message", errorMessage)
                .build()
                .toUriString();

        response.sendRedirect(errorUrl);
    }

    /**
     * Determine OAuth2 provider from request URI
     */
    private AuthProvider determineProvider(HttpServletRequest request) {
        String requestUri = request.getRequestURI();

        log.debug("Request URI: {}", requestUri);

        if (requestUri.contains("google")) {
            return AuthProvider.GOOGLE;
        } else if (requestUri.contains("github")) {
            return AuthProvider.GITHUB;
        }

        log.warn("Unknown OAuth2 provider, defaulting to LOCAL");
        return AuthProvider.LOCAL;
    }

    /**
     * Extract email from OAuth2 user attributes
     */
    private String extractEmail(OAuth2User oAuth2User, AuthProvider provider) {
        Map<String, Object> attributes = oAuth2User.getAttributes();

        switch (provider) {
            case GOOGLE:
                // Google: "email" field
                return (String) attributes.get("email");

            case GITHUB:
                // GitHub: "email" field (may be null if email is private)
                String email = (String) attributes.get("email");

                if (email == null || email.isEmpty()) {
                    // Fallback: Use login@github if email is private
                    String login = (String) attributes.get("login");
                    if (login != null) {
                        email = login + "@github.com";
                        log.warn("GitHub email is private, using fallback: {}", email);
                    }
                }

                return email;

            default:
                return (String) attributes.get("email");
        }
    }

    /**
     * Extract full name from OAuth2 user attributes
     */
    private String extractFullName(OAuth2User oAuth2User, AuthProvider provider) {
        Map<String, Object> attributes = oAuth2User.getAttributes();
        String name = (String) attributes.get("name");

        switch (provider) {
            case GOOGLE:
                // Google: "name" field
                return name;

            case GITHUB:
                // GitHub: "name" field (may be null)

                if (name == null || name.isEmpty()) {
                    // Fallback: Use login username
                    name = (String) attributes.get("login");
                    log.debug("GitHub name is null, using login: {}", name);
                }

                return name;

            default:

                // Fallback: Use email username
                if (name == null || name.isEmpty()) {
                    String email = (String) attributes.get("email");
                    if (email != null) {
                        name = email.split("@")[0];
                    } else {
                        name = "User";
                    }
                }

                return name;
        }
    }

    /**
     * Extract provider-specific user ID
     */
    private String extractProviderUserId(OAuth2User oAuth2User, AuthProvider provider) {
        Map<String, Object> attributes = oAuth2User.getAttributes();

        switch (provider) {
            case GOOGLE:
                // Google: "sub" field (Subject Identifier)
                return (String) attributes.get("sub");

            case GITHUB:
                // GitHub: "id" field
                Object id = attributes.get("id");
                return id != null ? String.valueOf(id) : null;

            default:
                // Try "sub" first, then "id"
                Object sub = attributes.get("sub");
                if (sub != null) {
                    return String.valueOf(sub);
                }

                Object idField = attributes.get("id");
                return idField != null ? String.valueOf(idField) : null;
        }
    }

    /**
     * Extract profile picture URL
     */
    private String extractProfilePictureUrl(OAuth2User oAuth2User, AuthProvider provider) {
        Map<String, Object> attributes = oAuth2User.getAttributes();

        switch (provider) {
            case GOOGLE:
                // Google: "picture" field
                return (String) attributes.get("picture");

            case GITHUB:
                // GitHub: "avatar_url" field
                return (String) attributes.get("avatar_url");

            default:
                // Try common fields
                String picture = (String) attributes.get("picture");
                if (picture != null) {
                    return picture;
                }

                return (String) attributes.get("avatar_url");
        }
    }
}