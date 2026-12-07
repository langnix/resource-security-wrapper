package io.github.langnix.security.resource.idp;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.JWTParser;
import lombok.AccessLevel;
import lombok.NoArgsConstructor;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.security.oauth2.server.resource.authentication.AbstractOAuth2TokenAuthenticationToken;

/**
 * Helpers that turn tokens, authentications and exceptions into log-safe values.
 * <p>
 * Never returns the token itself. All values that may originate from a token are
 * {@linkplain #sanitize(Object) sanitized}, because unverified tokens are
 * controlled by the caller (log injection).
 */
@NoArgsConstructor(access = AccessLevel.PRIVATE)
final class AuthenticationLogSupport {

    static final String NONE = "-";

    static final int MAX_LENGTH = 200;

    /**
     * Short, irreversible fingerprint of the token ({@code sha256:} plus the first
     * 8 hex digits of its SHA-256 hash) to correlate log entries of one token.
     */
    static String fingerprint(String token) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
            return "sha256:" + HexFormat.of().formatHex(hash, 0, 4);
        }
        catch (NoSuchAlgorithmException ex) {
            return NONE;
        }
    }

    /**
     * Replaces control characters (including line breaks) and truncates the value to
     * {@value #MAX_LENGTH} characters. {@code null} and blank values become {@value #NONE}.
     */
    static String sanitize(Object value) {
        if (value == null) {
            return NONE;
        }
        String text = value.toString();
        if (text.isBlank()) {
            return NONE;
        }
        StringBuilder result = new StringBuilder(Math.min(text.length(), MAX_LENGTH + 3));
        for (int i = 0; i < text.length() && result.length() < MAX_LENGTH; i++) {
            char c = text.charAt(i);
            result.append(Character.isISOControl(c) ? '_' : c);
        }
        if (text.length() > MAX_LENGTH) {
            result.append("...");
        }
        return result.toString();
    }

    /** Claims or attributes of an authenticated token, empty if there are none. */
    static Map<String, Object> attributes(Authentication authentication) {
        if (authentication instanceof AbstractOAuth2TokenAuthenticationToken<?> token) {
            return token.getTokenAttributes();
        }
        if (authentication.getPrincipal() instanceof OAuth2AuthenticatedPrincipal principal) {
            return principal.getAttributes();
        }
        return Map.of();
    }

    /** The first non-blank attribute of the given names, sanitized. */
    static String attribute(Map<String, Object> attributes, String... names) {
        for (String name : names) {
            String value = sanitize(attributes.get(name));
            if (!NONE.equals(value)) {
                return value;
            }
        }
        return NONE;
    }

    /** Sorted names of the granted authorities, so that log entries are comparable. */
    static List<String> authorities(Authentication authentication) {
        List<String> authorities = new ArrayList<>();
        for (GrantedAuthority authority : authentication.getAuthorities()) {
            authorities.add(sanitize(authority.getAuthority()));
        }
        authorities.sort(null);
        return authorities;
    }

    /** OAuth2 error code (e.g. {@code invalid_token}) or the exception's simple class name. */
    static String reason(AuthenticationException ex) {
        if (ex instanceof OAuth2AuthenticationException oauth2 && oauth2.getError() != null) {
            return sanitize(oauth2.getError().getErrorCode());
        }
        return ex.getClass().getSimpleName();
    }

    /**
     * Why the token was rejected. Lists every failed validation (e.g. expiry and
     * audience) if the cause chain contains a {@link JwtValidationException}, otherwise
     * the exception message.
     */
    static String cause(Throwable ex) {
        for (Throwable current = ex; current != null; current = current.getCause()) {
            if (current instanceof JwtValidationException validation && !validation.getErrors().isEmpty()) {
                List<String> descriptions = new ArrayList<>();
                validation.getErrors().forEach(error -> descriptions.add(
                        error.getDescription() != null ? error.getDescription() : error.getErrorCode()));
                return sanitize(String.join("; ", descriptions));
            }
        }
        return sanitize(ex.getMessage() != null ? ex.getMessage() : ex.getClass().getSimpleName());
    }

    /**
     * Format ({@code jwt} or {@code opaque}) and unverified issuer of a token. For
     * logging only: the issuer is not verified and must not be trusted.
     */
    static TokenInfo inspect(String token) {
        try {
            JWT jwt = JWTParser.parse(token);
            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            return new TokenInfo("jwt", claims != null ? sanitize(claims.getIssuer()) : NONE);
        }
        catch (ParseException | RuntimeException ex) {
            return new TokenInfo("opaque", NONE);
        }
    }

    record TokenInfo(String format, String issuer) {
    }
}
