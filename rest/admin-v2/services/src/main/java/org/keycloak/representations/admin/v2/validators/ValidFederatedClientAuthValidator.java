package org.keycloak.representations.admin.v2.validators;

import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

import org.keycloak.authentication.authenticators.client.FederatedJWTClientAuthenticator;
import org.keycloak.representations.admin.v2.OIDCClientRepresentation;
import org.keycloak.representations.admin.v2.validation.ValidFederatedClientAuth;
import org.keycloak.utils.StringUtil;

/**
 * Validates that the federated client authentication fields are consistent with the
 * {@link OIDCClientRepresentation.Auth#getMethod()}: {@code federated-jwt} requires both an identity
 * provider and a subject and does not allow a secret, while any other method must not specify the
 * two federated fields.
 */
public class ValidFederatedClientAuthValidator implements ConstraintValidator<ValidFederatedClientAuth, OIDCClientRepresentation.Auth> {

    @Override
    public boolean isValid(OIDCClientRepresentation.Auth auth, ConstraintValidatorContext context) {
        if (auth == null) {
            return true;
        }

        if (FederatedJWTClientAuthenticator.PROVIDER_ID.equals(auth.getMethod())) {
            boolean valid = true;
            if (StringUtil.isBlank(auth.getIdentityProvider())) {
                valid = false;
                addViolation(context, "identityProvider", "must not be blank when authentication method is federated-jwt");
            }
            if (StringUtil.isBlank(auth.getSubject())) {
                valid = false;
                addViolation(context, "subject", "must not be blank when authentication method is federated-jwt");
            }
            if (auth.getSecret() != null) {
                valid = false;
                addViolation(context, "secret", "must not be specified when authentication method is federated-jwt");
            }
            return valid;
        }

        boolean valid = true;
        if (auth.getIdentityProvider() != null) {
            valid = false;
            addViolation(context, "identityProvider", "can only be specified when authentication method is federated-jwt");
        }
        if (auth.getSubject() != null) {
            valid = false;
            addViolation(context, "subject", "can only be specified when authentication method is federated-jwt");
        }
        return valid;
    }

    private void addViolation(ConstraintValidatorContext context, String fieldName, String message) {
        context.disableDefaultConstraintViolation();
        context.buildConstraintViolationWithTemplate(message)
                .addPropertyNode(fieldName)
                .addConstraintViolation();
    }
}
