package io.github.langnix.security.resource.autoconfigure;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import io.github.langnix.security.resource.idp.IdentityProvider;
import io.github.langnix.security.resource.idp.JwtIdentityProvider;
import io.github.langnix.security.resource.idp.MultiIdpAuthenticationManager;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoders;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.SupplierJwtDecoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.util.StringUtils;

/**
 * Auto-configuration that turns the application into a stateless resource server
 * accepting tokens from all configured {@link IdentityProvider}s.
 */
@AutoConfiguration(before = { ServletWebSecurityAutoConfiguration.class,
        OAuth2ResourceServerAutoConfiguration.class })
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnBooleanProperty(name = "resource-security.enabled", matchIfMissing = true)
@EnableConfigurationProperties(ResourceSecurityProperties.class)
public class ResourceSecurityAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    MultiIdpAuthenticationManager multiIdpAuthenticationManager(ResourceSecurityProperties properties,
            ObjectProvider<IdentityProvider> customIdentityProviders) {
        List<IdentityProvider> idps = new ArrayList<>();
        for (Map.Entry<String, ResourceSecurityProperties.JwtIdp> entry : properties.idps().entrySet()) {
            idps.add(jwtIdentityProvider(entry.getKey(), entry.getValue()));
        }
        customIdentityProviders.orderedStream().forEach(idps::add);
        return new MultiIdpAuthenticationManager(idps);
    }

    @Bean
    @ConditionalOnMissingBean(SecurityFilterChain.class)
    SecurityFilterChain resourceSecurityFilterChain(HttpSecurity http, ResourceSecurityProperties properties,
            MultiIdpAuthenticationManager authenticationManager) throws Exception {
        String[] publicPaths = properties.publicPaths().toArray(String[]::new);
        http.authorizeHttpRequests(auth -> {
            if (publicPaths.length > 0) {
                auth.requestMatchers(publicPaths).permitAll();
            }
            auth.anyRequest().authenticated();
        })
            .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .csrf(csrf -> csrf.disable())
            .oauth2ResourceServer(rs -> rs.authenticationManagerResolver(request -> authenticationManager));
        return http.build();
    }

    static JwtIdentityProvider jwtIdentityProvider(String id, ResourceSecurityProperties.JwtIdp idp) {
        if (!StringUtils.hasText(idp.issuerUri())) {
            throw new IllegalStateException("resource-security.idps." + id + ".issuer-uri must be set");
        }
        return new JwtIdentityProvider(id, idp.issuerUri(), jwtDecoder(idp));
    }

    private static JwtDecoder jwtDecoder(ResourceSecurityProperties.JwtIdp idp) {
        OAuth2TokenValidator<Jwt> validator = JwtValidators.createDefaultWithIssuer(idp.issuerUri());
        if (!idp.audiences().isEmpty()) {
            validator = new DelegatingOAuth2TokenValidator<>(validator, new JwtClaimValidator<List<String>>("aud",
                    aud -> aud != null && aud.stream().anyMatch(idp.audiences()::contains)));
        }
        OAuth2TokenValidator<Jwt> finalValidator = validator;
        // Lazy, so that an unreachable IdP does not prevent the application from starting.
        return new SupplierJwtDecoder(() -> {
            JwtDecoder decoder = StringUtils.hasText(idp.jwkSetUri())
                    ? NimbusJwtDecoder.withJwkSetUri(idp.jwkSetUri()).build()
                    : JwtDecoders.fromIssuerLocation(idp.issuerUri());
            if (decoder instanceof NimbusJwtDecoder nimbus) {
                nimbus.setJwtValidator(finalValidator);
            }
            return decoder;
        });
    }
}
