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

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jetty.http.HttpStatus;
import org.openhab.core.auth.AuthenticatedUser;
import org.openhab.core.auth.AuthenticationException;
import org.openhab.core.auth.User;
import org.openhab.core.auth.UserRegistry;
import org.openhab.core.io.http.auth.AuthorizationCompleter;
import org.openhab.core.io.http.auth.ExternalLoginRequest;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import jakarta.servlet.http.HttpServletResponse;
import jakarta.ws.rs.core.HttpHeaders;

/**
 * Finishes external logins with the same authorization code that a login with a password results in.
 *
 * @author Uli Joergens - Initial contribution
 */
@NonNullByDefault
@Component(service = AuthorizationCompleter.class)
public class AuthorizationCompleterImpl implements AuthorizationCompleter {

    private final Logger logger = LoggerFactory.getLogger(AuthorizationCompleterImpl.class);

    private final UserRegistry userRegistry;

    @Activate
    public AuthorizationCompleterImpl(@Reference UserRegistry userRegistry) {
        this.userRegistry = userRegistry;
    }

    @Override
    public void complete(ExternalLoginRequest loginRequest, User user, HttpServletResponse response)
            throws AuthenticationException {
        if (!(loginRequest instanceof AuthorizationRequest authorizationRequest)) {
            throw new IllegalArgumentException("The login request was not created by the login page");
        }
        if (!(userRegistry.get(user.getName()) instanceof AuthenticatedUser registeredUser)) {
            throw new AuthenticationException("User not found or not able to hold sessions: " + user.getName());
        }

        String location = authorizationRequest.issueCode(userRegistry, registeredUser);
        if (authorizationRequest.externalHost() != null) {
            logger.info("User {} granted access to the external site {}", registeredUser.getName(),
                    authorizationRequest.redirectUri());
        }
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        response.addHeader(HttpHeaders.LOCATION, location);
        response.setStatus(HttpStatus.MOVED_TEMPORARILY_302);
    }
}
