package io.github.langnix.security.resource.autoconfigure;

import java.util.List;
import java.util.Map;

import io.github.langnix.security.resource.idp.IdentityProvider;
import io.github.langnix.security.resource.idp.JwtIdentityProvider;
import io.github.langnix.security.resource.idp.MultiIdpAuthenticationManager;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.web.SecurityFilterChain;

import static org.assertj.core.api.Assertions.assertThat;

class ResourceSecurityAutoConfigurationTest {

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(ResourceSecurityAutoConfiguration.class,
                SecurityAutoConfiguration.class, ServletWebSecurityAutoConfiguration.class));

    @Test
    void combinesConfiguredJwtIdpsAndCustomIdpBeans() {
        runner.withUserConfiguration(CustomIdpConfig.class)
            .withPropertyValues("resource-security.idps.keycloak.issuer=https://sso.example.com/realms/a",
                    "resource-security.idps.keycloak.jwk-set-uri=https://sso.example.com/realms/a/certs",
                    "resource-security.idps.entra.issuer-uri=https://login.example.com/tenant/v2.0",
                    "resource-security.public-paths=/actuator/health")
            .run(context -> {
                assertThat(context).hasSingleBean(SecurityFilterChain.class);
                assertThat(context.getBean(MultiIdpAuthenticationManager.class).identityProviders())
                    .extracting(IdentityProvider::id)
                    .containsExactly("keycloak", "entra", "legacy");
            });
    }

    @Test
    void failsWithoutIssuer() {
        runner.withPropertyValues("resource-security.idps.broken.jwk-set-uri=https://x/certs")
            .run(context -> assertThat(context).hasFailed()
                .getFailure()
                .rootCause()
                .hasMessageContaining("resource-security.idps.broken.issuer must be set"));
    }

    @Test
    void acceptsNonUrlIssuerWithJwkSetUri() {
        runner.withPropertyValues("resource-security.idps.legacy.issuer=my-legacy-idp",
                "resource-security.idps.legacy.jwk-set-uri=https://legacy.example.com/keys")
            .run(context -> assertThat(context.getBean(MultiIdpAuthenticationManager.class).identityProviders())
                .singleElement()
                .extracting(idp -> ((JwtIdentityProvider) idp).issuer())
                .isEqualTo("my-legacy-idp"));
    }

    @Test
    void failsOnNonUrlIssuerWithoutJwkSetUri() {
        runner.withPropertyValues("resource-security.idps.legacy.issuer=urn:example:idp")
            .run(context -> assertThat(context).hasFailed()
                .getFailure()
                .rootCause()
                .hasMessageContaining("resource-security.idps.legacy.jwk-set-uri must be set"));
    }

    @Test
    void deprecatedIssuerUriIsStillSupported() {
        runner.withPropertyValues("resource-security.idps.kc.issuer-uri=https://sso.example.com/realms/a")
            .run(context -> assertThat(context.getBean(MultiIdpAuthenticationManager.class).identityProviders())
                .singleElement()
                .extracting(idp -> ((JwtIdentityProvider) idp).issuer())
                .isEqualTo("https://sso.example.com/realms/a"));
    }

    @Test
    void acceptsIssuerAndIssuerUriWithSameValue() {
        runner.withPropertyValues("resource-security.idps.kc.issuer=https://sso.example.com/realms/a",
                "resource-security.idps.kc.issuer-uri=https://sso.example.com/realms/a")
            .run(context -> assertThat(context).hasNotFailed());
    }

    @Test
    void failsIfIssuerAndIssuerUriDiffer() {
        runner.withPropertyValues("resource-security.idps.kc.issuer=https://sso.example.com/realms/a",
                "resource-security.idps.kc.issuer-uri=https://sso.example.com/realms/b")
            .run(context -> assertThat(context).hasFailed()
                .getFailure()
                .rootCause()
                .hasMessageContaining("differ"));
    }

    @ParameterizedTest
    @CsvSource({ "https://sso.example.com/realms/a, true", "http://localhost:8080, true",
            "my-legacy-idp, false", "urn:example:idp, false", "'Issuer: X y', false", "https:no-host, false" })
    void detectsHttpUrlIssuers(String issuer, boolean expected) {
        assertThat(ResourceSecurityAutoConfiguration.isHttpUrl(issuer)).isEqualTo(expected);
    }

    @Test
    void rolesClaimAddsRoleAuthoritiesNextToScopes() {
        var idp = new ResourceSecurityProperties.JwtIdp("https://idp", null, null, List.of(), "realm_access.roles", "ROLE_");
        Jwt jwt = Jwt.withTokenValue("t")
            .header("alg", "none")
            .subject("alice")
            .claim("scope", "read")
            .claim("realm_access", Map.of("roles", List.of("admin")))
            .build();

        var authentication = ResourceSecurityAutoConfiguration.authenticationConverter("kc", idp).convert(jwt);

        assertThat(AuthorityUtils.authorityListToSet(authentication.getAuthorities()))
            .contains("SCOPE_read", "ROLE_admin");
    }

    @Test
    void rolesClaimWithEscapedDotAndCustomPrefix() {
        runner.withPropertyValues("resource-security.idps.auth0.issuer-uri=https://tenant.auth0.com/",
                "resource-security.idps.auth0.roles-claim=https://example\\.com/roles",
                "resource-security.idps.auth0.role-prefix=GROUP_")
            .run(context -> {
                var idp = context.getBean(ResourceSecurityProperties.class).idps().get("auth0");
                Jwt jwt = Jwt.withTokenValue("t")
                    .header("alg", "none")
                    .subject("alice")
                    .claim("https://example.com/roles", List.of("admin"))
                    .build();

                var authentication = ResourceSecurityAutoConfiguration.authenticationConverter("auth0", idp)
                    .convert(jwt);

                assertThat(AuthorityUtils.authorityListToSet(authentication.getAuthorities()))
                    .contains("GROUP_admin")
                    .doesNotContain("ROLE_admin");
            });
    }

    @Test
    void withoutRolesClaimOnlyScopesAreMapped() {
        var idp = new ResourceSecurityProperties.JwtIdp("https://idp", null, null, List.of(), null, "ROLE_");
        Jwt jwt = Jwt.withTokenValue("t").header("alg", "none").subject("alice").claim("scope", "read").build();

        var authentication = ResourceSecurityAutoConfiguration.authenticationConverter("kc", idp).convert(jwt);

        assertThat(AuthorityUtils.authorityListToSet(authentication.getAuthorities())).contains("SCOPE_read")
            .noneMatch(authority -> authority.startsWith("ROLE_"));
    }

    @Test
    void failsOnInvalidRolesClaim() {
        runner.withPropertyValues("resource-security.idps.kc.issuer=https://idp",
                "resource-security.idps.kc.roles-claim=realm_access..roles")
            .run(context -> assertThat(context).hasFailed()
                .getFailure()
                .rootCause()
                .hasMessageContaining("empty segment"));
    }

    @Test
    void canBeDisabled() {
        runner.withPropertyValues("resource-security.enabled=false")
            .run(context -> assertThat(context).doesNotHaveBean(MultiIdpAuthenticationManager.class));
    }

    @Configuration(proxyBeanMethods = false)
    static class CustomIdpConfig {

        @Bean
        IdentityProvider legacyIdp() {
            return new IdentityProvider() {
                @Override
                public String id() {
                    return "legacy";
                }

                @Override
                public boolean supports(String bearerToken) {
                    return bearerToken.startsWith("LEG-");
                }

                @Override
                public Authentication authenticate(String bearerToken) {
                    return new TestingAuthenticationToken(bearerToken, null, "ROLE_USER");
                }
            };
        }
    }
}
