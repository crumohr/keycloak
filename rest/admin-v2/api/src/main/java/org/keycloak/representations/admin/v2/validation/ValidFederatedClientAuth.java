package org.keycloak.representations.admin.v2.validation;

import java.lang.annotation.Retention;
import java.lang.annotation.Target;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;

import org.keycloak.representations.admin.v2.OIDCClientRepresentation;

import static java.lang.annotation.ElementType.TYPE;
import static java.lang.annotation.RetentionPolicy.RUNTIME;

/**
 * Validation constraint that requires {@link OIDCClientRepresentation.Auth#getIdentityProvider()} and
 * {@link OIDCClientRepresentation.Auth#getSubject()} when {@link OIDCClientRepresentation.Auth#getMethod()}
 * is the federated JWT, and rejects them together with a secret for any other method.
 */
@Target(TYPE)
@Retention(RUNTIME)
@Constraint(validatedBy = {})
public @interface ValidFederatedClientAuth {

    String message() default "Both identityProvider and subject are required for federated-jwt authentication, which does not allow a secret; they are not valid for any other authentication method";

    Class<?>[] groups() default {};

    Class<? extends Payload>[] payload() default {};

    String[] affectedFieldNames() default {"identityProvider", "subject"};
}
