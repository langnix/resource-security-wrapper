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
      roles-claim: realm_access.roles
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
| `resource-security.idps.<id>.roles-claim` | optional, Claim, aus dem die Rollen geladen werden (siehe unten) |
| `resource-security.idps.<id>.role-prefix` | Präfix der Rollen-Authorities (Default `ROLE_`) |

### Rollen-Claim

Mit `roles-claim` wird pro IdP festgelegt, aus welchem Claim die Rollen gelesen
werden. Jede Rolle wird zu einer Authority `<role-prefix><Rolle>`, also z. B.
`ROLE_admin`, sodass `hasRole("admin")` funktioniert. Die Scopes (`SCOPE_…`)
bleiben zusätzlich erhalten.

| `roles-claim` | liest |
|---|---|
| `roles` | Claim `roles` |
| `realm_access.roles` | Eintrag `roles` im Objekt `realm_access` |
| `resource_access.my-api.roles` | beliebig tief verschachtelt |
| `https://example\.com/roles` | Claim mit dem Namen `https://example.com/roles` |
| `a\.b.c` | Eintrag `c` im Claim `a.b` |
| `a\\b` | Claim `a\b` (Backslash selbst escapen) |

Der Wert darf ein JSON-Array oder ein String sein; ein String wird an Leerzeichen
getrennt. Fehlt der Claim, bekommt der Nutzer keine Rollen. Ein ungültiger Pfad
(z. B. `a..b`) verhindert den Start mit einer Fehlermeldung.

In YAML den Pfad mit Backslash in einfache Anführungszeichen setzen:
`roles-claim: 'https://example\.com/roles'`. In `.properties`-Dateien muss der
Backslash verdoppelt werden: `…roles-claim=https://example\\.com/roles`.

Eigene IdPs können die Logik über `ClaimPath` und
`ClaimPathGrantedAuthoritiesConverter#authorities(Map)` wiederverwenden.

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
