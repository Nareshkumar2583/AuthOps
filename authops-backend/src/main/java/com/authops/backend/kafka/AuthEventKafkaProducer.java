package com.authops.backend.kafka;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Service;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

@Service
@ConditionalOnProperty(name = "authops.kafka.enabled", havingValue = "true")
public class AuthEventKafkaProducer {

    private static final Logger LOGGER = LoggerFactory.getLogger(AuthEventKafkaProducer.class);

    private final KafkaTemplate<String, AuthEventMessage> kafkaTemplate;
    private final String eventsTopic;
    private final AtomicLong producedCount = new AtomicLong();
    private final AtomicLong failedCount = new AtomicLong();

    public AuthEventKafkaProducer(
            KafkaTemplate<String, AuthEventMessage> kafkaTemplate,
            @Value("${authops.kafka.topics.events:authops.authentication.events}") String eventsTopic) {
        this.kafkaTemplate = kafkaTemplate;
        this.eventsTopic = eventsTopic;
    }

    public void publish(AuthEventMessage message) {
        try {
            kafkaTemplate.send(eventsTopic, message.eventId().toString(), message)
                    .get(5, TimeUnit.SECONDS);
            producedCount.incrementAndGet();
            LOGGER.info("Published auth event to Kafka: eventId={} topic={} type={} status={}",
                    message.eventId(), eventsTopic, message.eventType(), message.status());
        } catch (Exception exception) {
            failedCount.incrementAndGet();
            throw new IllegalStateException("Failed to publish authentication event to Kafka", exception);
        }
    }

    public long getProducedCount() {
        return producedCount.get();
    }

    public long getFailedCount() {
        return failedCount.get();
    }
}
