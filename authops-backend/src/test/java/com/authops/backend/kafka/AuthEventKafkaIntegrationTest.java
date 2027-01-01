package com.authops.backend.kafka;

import com.authops.backend.repository.AuthEventRepository;
import org.apache.kafka.clients.consumer.Consumer;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.ConsumerRecords;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.kafka.core.DefaultKafkaConsumerFactory;
import org.springframework.kafka.test.EmbeddedKafkaBroker;
import org.springframework.kafka.test.context.EmbeddedKafka;
import org.springframework.kafka.test.utils.KafkaTestUtils;
import org.springframework.test.context.TestPropertySource;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest
@EmbeddedKafka(
        partitions = 1,
        topics = {
                "authops.authentication.events",
                "authops.security.detections",
                "authops.security.alerts",
                "authops.dead-letter"
        }
)
@TestPropertySource(properties = {
        "authops.kafka.enabled=true",
        "spring.kafka.bootstrap-servers=${spring.embedded.kafka.brokers}",
        "spring.kafka.listener.auto-startup=true",
        "authops.kafka.retry-backoff-millis=50",
        "authops.kafka.max-retries=1"
})
class AuthEventKafkaIntegrationTest {

    @Autowired
    private AuthEventKafkaProducer producer;

    @Autowired
    private AuthEventKafkaConsumer consumer;

    @Autowired
    private AuthEventRepository authEventRepository;

    @Autowired
    private EmbeddedKafkaBroker embeddedKafkaBroker;

    @BeforeEach
    void setUp() {
        authEventRepository.deleteAll();
    }

    @Test
    void publishesAndConsumesIdempotentlyWithoutDuplicatePersistence() throws Exception {
        UUID eventId = UUID.randomUUID();
        AuthEventMessage msg = new AuthEventMessage(
                eventId,
                AuthEventMessage.CURRENT_SCHEMA_VERSION,
                "LOGIN_ERROR",
                "FAILURE",
                "authops",
                "kafka-user",
                "u-k1",
                "10.0.0.88",
                "invalid_user_credentials",
                Instant.parse("2027-01-01T14:00:00Z"),
                Instant.now());

        producer.publish(msg);
        producer.publish(msg); // Duplicate eventId

        long deadline = System.currentTimeMillis() + 8000;
        while (System.currentTimeMillis() < deadline && consumer.getDuplicateCount() < 1) {
            Thread.sleep(100);
        }

        assertEquals(1L, authEventRepository.count());
        assertTrue(authEventRepository.existsByExternalEventId(eventId));
        assertTrue(producer.getProducedCount() >= 2);
        assertTrue(consumer.getDuplicateCount() >= 1);
    }

    @Test
    void routesInvalidEventToDeadLetterTopicAfterRetries() {
        AuthEventMessage invalid = new AuthEventMessage(
                UUID.randomUUID(),
                AuthEventMessage.CURRENT_SCHEMA_VERSION,
                "UNSUPPORTED_TYPE",
                "FAILURE",
                "authops",
                "bad-user",
                null,
                "10.0.0.88",
                null,
                Instant.now(),
                Instant.now());

        Map<String, Object> consumerProps = KafkaTestUtils.consumerProps("dlq-verifier", "true", embeddedKafkaBroker);
        consumerProps.put(ConsumerConfig.AUTO_OFFSET_RESET_CONFIG, "earliest");
        try (Consumer<String, String> dlqConsumer = new DefaultKafkaConsumerFactory<>(
                consumerProps, new StringDeserializer(), new StringDeserializer()).createConsumer()) {
            dlqConsumer.subscribe(List.of("authops.dead-letter"));

            producer.publish(invalid);

            ConsumerRecords<String, String> records = KafkaTestUtils.getRecords(dlqConsumer, Duration.ofSeconds(8));
            assertTrue(records.count() >= 1);
        }
    }
}
