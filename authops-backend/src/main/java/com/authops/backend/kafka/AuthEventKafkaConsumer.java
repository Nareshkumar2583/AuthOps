package com.authops.backend.kafka;

import com.authops.backend.service.AuthEventService;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Service;

import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

@Service
@ConditionalOnProperty(name = "authops.kafka.enabled", havingValue = "true")
public class AuthEventKafkaConsumer {

    private static final Logger LOGGER = LoggerFactory.getLogger(AuthEventKafkaConsumer.class);

    private final AuthEventService authEventService;
    private final Validator validator;
    private final AtomicLong consumedCount = new AtomicLong();
    private final AtomicLong duplicateCount = new AtomicLong();
    private final AtomicLong failureCount = new AtomicLong();

    public AuthEventKafkaConsumer(AuthEventService authEventService, Validator validator) {
        this.authEventService = authEventService;
        this.validator = validator;
    }

    @KafkaListener(
            topics = "${authops.kafka.topics.events:authops.authentication.events}",
            groupId = "${spring.kafka.consumer.group-id:authops-backend}")
    public void consume(AuthEventMessage message) {
        Set<ConstraintViolation<AuthEventMessage>> violations = validator.validate(message);
        if (!violations.isEmpty()) {
            failureCount.incrementAndGet();
            throw new IllegalArgumentException("Invalid AuthEventMessage schema: " + violations.iterator().next().getMessage());
        }

        try {
            AuthEventService.RecordedEventResult result = authEventService.recordKafkaEvent(message);
            if (result.duplicate()) {
                duplicateCount.incrementAndGet();
                LOGGER.info("Duplicate Kafka event ignored: eventId={}", message.eventId());
            } else {
                consumedCount.incrementAndGet();
            }
        } catch (RuntimeException exception) {
            failureCount.incrementAndGet();
            throw exception;
        }
    }

    public long getConsumedCount() {
        return consumedCount.get();
    }

    public long getDuplicateCount() {
        return duplicateCount.get();
    }

    public long getFailureCount() {
        return failureCount.get();
    }
}
