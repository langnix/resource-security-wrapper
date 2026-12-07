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
 *       issuer: https://sso.example.com/realms/demo
 *       audiences: my-api
 *       roles-claim: realm_access.roles
 *     legacy:
 *       issuer: my-legacy-idp
 *       jwk-set-uri: https://legacy.example.com/keys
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
     * @param issuer expected {@code iss} claim, compared as exact string. May be any
     *        string (e.g. {@code my-legacy-idp} or {@code urn:example:idp}); if it is
     *        an absolute http(s) URL it is also used for OIDC discovery when no JWK set
     *        URI is given
     * @param issuerUri deprecated alias of {@code issuer}
     * @param jwkSetUri JWK set URI, avoids the discovery request; required if
     *        {@code issuer} is not an http(s) URL
     * @param audiences accepted {@code aud} values; empty means no audience check
     * @param rolesClaim optional claim the roles are read from; a dot separates nesting
     *        levels ({@code realm_access.roles}), {@code \.} is a literal dot in a claim
     *        name ({@code https://example\.com/roles})
     * @param rolePrefix prefix of the authorities created from {@code rolesClaim}
     */
    public record JwtIdp(String issuer, String issuerUri, String jwkSetUri, @DefaultValue List<String> audiences,
            String rolesClaim, @DefaultValue("ROLE_") String rolePrefix) {
    }
}
