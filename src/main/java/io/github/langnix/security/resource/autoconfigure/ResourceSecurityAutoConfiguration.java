package io.github.langnix.security.resource.autoconfigure;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import io.github.langnix.security.resource.claims.ClaimPath;
import io.github.langnix.security.resource.claims.ClaimPathGrantedAuthoritiesConverter;
import io.github.langnix.security.resource.idp.IdentityProvider;
import io.github.langnix.security.resource.idp.JwtIdentityProvider;
import io.github.langnix.security.resource.idp.MultiIdpAuthenticationManager;

import lombok.extern.slf4j.Slf4j;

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
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoders;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.SupplierJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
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
@Slf4j
public class ResourceSecurityAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    MultiIdpAuthenticationManager multiIdpAuthenticationManager(ResourceSecurityProperties properties,
            ObjectProvider<IdentityProvider> customIdentityProviders) {
        List<IdentityProvider> idps = new ArrayList<>();
        for (Map.Entry<String, ResourceSecurityProperties.JwtIdp> entry : properties.idps().entrySet()) {
            ResourceSecurityProperties.JwtIdp idp = entry.getValue();
            idps.add(jwtIdentityProvider(entry.getKey(), idp));
            log.info("Configured JWT identity provider: idp={} issuer={} jwk-set-uri={} audiences={} roles-claim={}",
                    entry.getKey(), idp.issuerUri(), StringUtils.hasText(idp.jwkSetUri()) ? idp.jwkSetUri()
                            : "(discovery)", idp.audiences().isEmpty() ? "(not checked)" : idp.audiences(),
                    StringUtils.hasText(idp.rolesClaim()) ? idp.rolesClaim() : "(none)");
        }
        customIdentityProviders.orderedStream().forEach(idp -> {
            idps.add(idp);
            log.info("Registered custom identity provider: idp={} type={}", idp.id(), idp.getClass().getName());
        });
        if (idps.isEmpty()) {
            log.warn("No identity provider configured, every bearer token will be rejected");
        }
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
        return new JwtIdentityProvider(id, idp.issuerUri(), jwtDecoder(idp), authenticationConverter(id, idp));
    }

    static JwtAuthenticationConverter authenticationConverter(String id,
            ResourceSecurityProperties.JwtIdp idp) {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        if (!StringUtils.hasText(idp.rolesClaim())) {
            return converter;
        }
        ClaimPath path;
        try {
            path = ClaimPath.parse(idp.rolesClaim());
        }
        catch (IllegalArgumentException ex) {
            throw new IllegalStateException("resource-security.idps." + id + ".roles-claim is invalid: "
                    + ex.getMessage(), ex);
        }
        JwtGrantedAuthoritiesConverter scopes = new JwtGrantedAuthoritiesConverter();
        ClaimPathGrantedAuthoritiesConverter roles = new ClaimPathGrantedAuthoritiesConverter(path,
                idp.rolePrefix());
        converter.setJwtGrantedAuthoritiesConverter(jwt -> {
            List<GrantedAuthority> authorities = new ArrayList<>(scopes.convert(jwt));
            authorities.addAll(roles.convert(jwt));
            return authorities;
        });
        return converter;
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
