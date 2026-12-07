package io.github.langnix.security.resource.autoconfigure;

import java.net.URI;
import java.net.URISyntaxException;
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
import org.springframework.boot.context.properties.source.ConfigurationPropertyName;
import org.springframework.boot.context.properties.source.ConfigurationPropertyName.Form;
import org.springframework.boot.context.properties.source.ConfigurationPropertySource;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.context.properties.source.IterableConfigurationPropertySource;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.core.convert.converter.Converter;
import org.springframework.core.env.Environment;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoders;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.MappedJwtClaimSetConverter;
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

    /**
     * Spring's default claim conversion, except that {@code iss} is kept as plain string.
     * The default coerces {@code iss} into a URI and rejects issuers like
     * {@code Issuer: X y}, although RFC 7519 allows any string.
     */
    private static final Converter<Map<String, Object>, Map<String, Object>> CLAIM_SET_CONVERTER;

    static {
        Map<String, Converter<Object, ?>> converters = Map.of(JwtClaimNames.ISS, Object::toString);
        CLAIM_SET_CONVERTER = MappedJwtClaimSetConverter.withDefaults(converters);
    }

    @Bean
    @ConditionalOnMissingBean
    MultiIdpAuthenticationManager multiIdpAuthenticationManager(ResourceSecurityProperties properties,
            ObjectProvider<IdentityProvider> customIdentityProviders, Environment environment) {
        failOnRemovedIssuerUri(environment);
        List<IdentityProvider> idps = new ArrayList<>();
        for (Map.Entry<String, ResourceSecurityProperties.JwtIdp> entry : properties.idps().entrySet()) {
            ResourceSecurityProperties.JwtIdp idp = entry.getValue();
            JwtIdentityProvider jwtIdp = jwtIdentityProvider(entry.getKey(), idp);
            idps.add(jwtIdp);
            log.info("Configured JWT identity provider: idp={} issuer={} issuer-type={} jwk-set-uri={} audiences={} "
                    + "roles-claim={}", entry.getKey(), jwtIdp.issuer(), isHttpUrl(jwtIdp.issuer()) ? "url" : "string",
                    StringUtils.hasText(idp.jwkSetUri()) ? idp.jwkSetUri() : "(discovery)",
                    idp.audiences().isEmpty() ? "(not checked)" : idp.audiences(),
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
        if (!StringUtils.hasText(idp.issuer())) {
            throw new IllegalStateException("resource-security.idps." + id + ".issuer must be set");
        }
        String issuer = idp.issuer();
        if (!StringUtils.hasText(idp.jwkSetUri()) && !isHttpUrl(issuer)) {
            throw new IllegalStateException("resource-security.idps." + id + ".jwk-set-uri must be set, because the "
                    + "issuer '" + issuer + "' is not an http(s) URL and cannot be used for OIDC discovery");
        }
        return new JwtIdentityProvider(id, issuer, jwtDecoder(issuer, idp), authenticationConverter(id, idp));
    }

    private static final ConfigurationPropertyName IDPS = ConfigurationPropertyName.of("resource-security.idps");

    /**
     * {@code issuer-uri} was renamed to {@code issuer}. Spring ignores unknown
     * properties, so without this check an old configuration would silently drop the IdP.
     */
    static void failOnRemovedIssuerUri(Environment environment) {
        for (ConfigurationPropertySource source : ConfigurationPropertySources.get(environment)) {
            if (!(source instanceof IterableConfigurationPropertySource iterable)) {
                continue;
            }
            iterable.stream()
                .filter(name -> IDPS.isAncestorOf(name) && name.getNumberOfElements() == 4
                        && "issueruri".equals(name.getLastElement(Form.UNIFORM)))
                .findFirst()
                .ifPresent(name -> {
                    String prefix = "resource-security.idps." + name.getElement(2, Form.ORIGINAL) + ".";
                    throw new IllegalStateException(prefix + "issuer-uri is no longer supported, rename it to "
                            + prefix + "issuer");
                });
        }
    }

    /** Whether the issuer is an absolute http(s) URL, i.e. usable for OIDC discovery. */
    static boolean isHttpUrl(String issuer) {
        try {
            URI uri = new URI(issuer);
            return ("https".equalsIgnoreCase(uri.getScheme()) || "http".equalsIgnoreCase(uri.getScheme()))
                    && uri.getHost() != null;
        }
        catch (URISyntaxException ex) {
            return false;
        }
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

    private static JwtDecoder jwtDecoder(String issuer, ResourceSecurityProperties.JwtIdp idp) {
        OAuth2TokenValidator<Jwt> validator = JwtValidators.createDefaultWithIssuer(issuer);
        if (!idp.audiences().isEmpty()) {
            validator = new DelegatingOAuth2TokenValidator<>(validator, new JwtClaimValidator<List<String>>("aud",
                    aud -> aud != null && aud.stream().anyMatch(idp.audiences()::contains)));
        }
        OAuth2TokenValidator<Jwt> finalValidator = validator;
        // Lazy, so that an unreachable IdP does not prevent the application from starting.
        return new SupplierJwtDecoder(() -> {
            JwtDecoder decoder = StringUtils.hasText(idp.jwkSetUri())
                    ? NimbusJwtDecoder.withJwkSetUri(idp.jwkSetUri()).build()
                    : JwtDecoders.fromIssuerLocation(issuer);
            if (decoder instanceof NimbusJwtDecoder nimbus) {
                nimbus.setJwtValidator(finalValidator);
                nimbus.setClaimSetConverter(CLAIM_SET_CONVERTER);
            }
            return decoder;
        });
    }
}
