package io.github.langnix.security.resource.autoconfigure;

import java.util.List;
import java.util.Map;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Configuration under {@code resource-security.*}.
 *
 * <pre>
 * resource-security:
 *   public-paths: /actuator/health
 *   idps:
 *     keycloak:
 *       issuer-uri: https://sso.example.com/realms/demo
 *       audiences: my-api
 *       roles-claim: realm_access.roles
 * </pre>
 *
 * @param enabled whether the wrapper contributes its {@code SecurityFilterChain}
 * @param publicPaths request paths that are accessible without authentication
 * @param idps standard JWT issuers, keyed by IdP id
 */
@ConfigurationProperties("resource-security")
public record ResourceSecurityProperties(
        @DefaultValue("true") boolean enabled,
        @DefaultValue List<String> publicPaths,
        @DefaultValue Map<String, JwtIdp> idps) {

    /**
     * A standard JWT issuer.
     *
     * @param issuerUri expected {@code iss} claim; also used for OIDC discovery if no
     *        JWK set URI is given
     * @param jwkSetUri optional JWK set URI, avoids the discovery request
     * @param audiences accepted {@code aud} values; empty means no audience check
     * @param rolesClaim optional claim the roles are read from; a dot separates nesting
     *        levels ({@code realm_access.roles}), {@code \.} is a literal dot in a claim
     *        name ({@code https://example\.com/roles})
     * @param rolePrefix prefix of the authorities created from {@code rolesClaim}
     */
    public record JwtIdp(String issuerUri, String jwkSetUri, @DefaultValue List<String> audiences,
            String rolesClaim, @DefaultValue("ROLE_") String rolePrefix) {
    }
}
