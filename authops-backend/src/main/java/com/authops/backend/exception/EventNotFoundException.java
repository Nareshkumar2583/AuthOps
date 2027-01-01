package com.authops.backend.exception;

import java.util.UUID;

public class EventNotFoundException extends RuntimeException {

    public EventNotFoundException(UUID id) {
        super("Authentication event not found: " + id);
    }
}
