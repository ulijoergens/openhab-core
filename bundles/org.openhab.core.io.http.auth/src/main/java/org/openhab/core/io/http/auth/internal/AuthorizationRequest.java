/*
 * Copyright (c) 2010-2026 Contributors to the openHAB project
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0
 *
 * SPDX-License-Identifier: EPL-2.0
 */
package org.openhab.core.io.http.auth.internal;

import java.util.UUID;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.auth.AuthenticatedUser;
import org.openhab.core.auth.PendingToken;
import org.openhab.core.auth.User;
import org.openhab.core.auth.UserRegistry;
import org.openhab.core.io.http.auth.ExternalLoginRequest;

/**
 * An authorization request that has passed the checks of the {@link AuthorizePageServlet}.
 *
 * @param externalHost the host the user has confirmed, or null if the redirect URI is on openHAB's own origin
 *
 * @author Uli Joergens - Initial contribution
 */
@NonNullByDefault
record AuthorizationRequest(String clientId, String redirectUri, String scope, @Nullable String codeChallenge,
        @Nullable String codeChallengeMethod, @Nullable String state,
        @Nullable String externalHost) implements ExternalLoginRequest {

    /**
     * Stores a new authorization code in the profile of the user.
     *
     * @return the address that delivers the code to the client
     */
    String issueCode(UserRegistry userRegistry, User user) {
        String authorizationCode = UUID.randomUUID().toString().replace("-", "");
        if (user instanceof AuthenticatedUser authenticatedUser) {
            authenticatedUser.setPendingToken(new PendingToken(authorizationCode, clientId, redirectUri, scope,
                    codeChallenge, codeChallengeMethod));
            userRegistry.update(authenticatedUser);
        }
        return AuthorizePageServlet.getRedirectUri(redirectUri, authorizationCode, null, state);
    }
}
