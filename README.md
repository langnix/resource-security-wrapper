# resource-security-wrapper

Wrapper um Spring Security zur vereinfachten Konfiguration von Resource Servern,
die Tokens von **mehreren Identity Providern (IdPs)** akzeptieren, auch von
**nicht standardkonformen IdPs**.

- Java 21, Spring Boot 4.2, Spring Security 7.2, Gradle 9.9 (Groovy DSL)
- Einbinden als Dependency, Konfiguration über `application.yml`

## Funktionsweise

Jeder eingehende Bearer-Token wird an den ersten `IdentityProvider` weitergereicht,
der ihn per `supports(token)` für sich beansprucht:

1. **Standard-IdPs (JWT/OIDC)** werden per Property konfiguriert. Zuständig ist der
   IdP, dessen `issuer-uri` zum `iss`-Claim des Tokens passt. Die Validierung
   (Signatur, Ablauf, Issuer, optional Audience) übernimmt Spring Security.
2. **Nicht standardkonforme IdPs** werden als Spring-Bean registriert, die
   `IdentityProvider` implementiert, und können Tokens beliebig prüfen
   (z. B. opake Tokens per Introspection oder proprietäre Formate).

## Konfiguration

```yaml
resource-security:
  public-paths: /actuator/health
  idps:
    keycloak:
      issuer-uri: https://sso.example.com/realms/demo
      audiences: my-api
    entra:
      issuer-uri: https://login.microsoftonline.com/<tenant>/v2.0
      jwk-set-uri: https://login.microsoftonline.com/<tenant>/discovery/v2.0/keys
```

| Property | Bedeutung |
|---|---|
| `resource-security.enabled` | Wrapper aktivieren (Default `true`) |
| `resource-security.public-paths` | Pfade ohne Authentifizierung |
| `resource-security.idps.<id>.issuer-uri` | erwarteter `iss`-Claim, Pflicht |
| `resource-security.idps.<id>.jwk-set-uri` | optional, sonst OIDC-Discovery über `issuer-uri` |
| `resource-security.idps.<id>.audiences` | optional, akzeptierte `aud`-Werte |

Die Schlüssel der IdPs werden erst beim ersten Request geladen, damit ein nicht
erreichbarer IdP den Start der Anwendung nicht verhindert.

## Eigener IdP

```java
@Bean
IdentityProvider legacySso(LegacySsoClient client) {
    return new IdentityProvider() {
        public String id() { return "legacy-sso"; }
        public boolean supports(String token) { return token.startsWith("LSSO-"); }
        public Authentication authenticate(String token) { return client.validate(token); }
    };
}
```

## Eigene SecurityFilterChain

Definiert die Anwendung eine eigene `SecurityFilterChain`, tritt die des Wrappers
zurück. Der `MultiIdpAuthenticationManager` kann dann direkt verwendet werden:

```java
http.oauth2ResourceServer(rs -> rs.authenticationManagerResolver(request -> multiIdpAuthenticationManager));
```

## Build

```bash
./gradlew build
```

Einbinden in einer Anwendung:

```groovy
dependencies {
    implementation 'io.github.langnix:resource-security-wrapper:0.1.0-SNAPSHOT'
}
```
