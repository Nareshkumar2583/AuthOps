package com.authops.backend.exception;

import com.authops.backend.alert.AlertStatus;

public class InvalidAlertTransitionException extends RuntimeException {

    public InvalidAlertTransitionException(AlertStatus from, AlertStatus to) {
        super("Invalid alert status transition from " + from + " to " + to);
    }
}
