package io.github.langnix.security.resource.autoconfigure;

import io.github.langnix.security.resource.idp.IdentityProvider;
import io.github.langnix.security.resource.idp.MultiIdpAuthenticationManager;
import org.junit.jupiter.api.Test;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.SecurityFilterChain;

import static org.assertj.core.api.Assertions.assertThat;

class ResourceSecurityAutoConfigurationTest {

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(ResourceSecurityAutoConfiguration.class,
                SecurityAutoConfiguration.class, ServletWebSecurityAutoConfiguration.class));

    @Test
    void combinesConfiguredJwtIdpsAndCustomIdpBeans() {
        runner.withUserConfiguration(CustomIdpConfig.class)
            .withPropertyValues("resource-security.idps.keycloak.issuer-uri=https://sso.example.com/realms/a",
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
    void failsWithoutIssuerUri() {
        runner.withPropertyValues("resource-security.idps.broken.jwk-set-uri=https://x/certs")
            .run(context -> assertThat(context).hasFailed());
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
