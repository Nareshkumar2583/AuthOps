package com.authops.backend.alert;

import com.authops.backend.detection.DetectionEngine;
import com.authops.backend.detection.DetectionResult;
import com.authops.backend.detection.Severity;
import com.authops.backend.detection.scoring.RiskScoringService;
import com.authops.backend.model.AuthEvent;
import com.authops.backend.repository.AuthEventRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@WithMockUser(roles = "SECURITY_ANALYST")
class AlertControllerIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private AlertRepository alertRepository;

    @Autowired
    private AuthEventRepository authEventRepository;

    @Autowired
    private AlertService alertService;

    @BeforeEach
    void setUp() {
        alertRepository.deleteAll();
        authEventRepository.deleteAll();
    }

    @Test
    void generatesAlertFromRepeatedBruteForceEventsAndSupportsLifecycleApi() throws Exception {
        String uniqueUser = "bf-user-" + UUID.randomUUID();
        Instant base = Instant.parse("2027-01-01T12:00:00Z");

        // Send 11 failed login events (threshold = 10 -> triggers on 10th and deduplicates on 11th)
        for (int i = 0; i < 11; i++) {
            String payload = """
                    {
                      "eventType":"LOGIN_ERROR",
                      "status":"FAILURE",
                      "realm":"authops",
                      "username":"%s",
                      "ipAddress":"10.10.10.5",
                      "error":"invalid_user_credentials",
                      "timestamp":"%s"
                    }
                    """.formatted(uniqueUser, base.plusSeconds(i * 5L).toString());

            mockMvc.perform(post("/api/v1/events")
                            .contentType("application/json")
                            .content(payload))
                    .andExpect(status().isAccepted());
        }

        // Only 1 active alert should exist with occurrenceCount = 2
        List<Alert> alerts = alertRepository.findAll();
        assertEquals(1, alerts.size());
        Alert alert = alerts.get(0);
        assertEquals("BRUTE_FORCE_001", alert.getRuleId());
        assertEquals(2L, alert.getOccurrenceCount());
        assertEquals(AlertStatus.OPEN, alert.getStatus());

        // Filter and paginate via GET /api/v1/alerts
        mockMvc.perform(get("/api/v1/alerts")
                        .param("status", "OPEN")
                        .param("realm", "authops")
                        .param("username", uniqueUser)
                        .param("page", "0")
                        .param("size", "10"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content", hasSize(1)))
                .andExpect(jsonPath("$.content[0].ruleId").value("BRUTE_FORCE_001"))
                .andExpect(jsonPath("$.content[0].occurrenceCount").value(2))
                .andExpect(jsonPath("$.totalElements").value(1));

        // Get by ID
        mockMvc.perform(get("/api/v1/alerts/{id}", alert.getId()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(alert.getId().toString()))
                .andExpect(jsonPath("$.evidence.targetUsername").value(uniqueUser));

        // Missing ID -> 404
        mockMvc.perform(get("/api/v1/alerts/{id}", UUID.randomUUID()))
                .andExpect(status().isNotFound());

        // Transition OPEN -> ACKNOWLEDGED
        mockMvc.perform(patch("/api/v1/alerts/{id}/status", alert.getId())
                        .contentType("application/json")
                        .content("{\"status\":\"ACKNOWLEDGED\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ACKNOWLEDGED"))
                .andExpect(jsonPath("$.acknowledgedAt").isNotEmpty());

        // Transition ACKNOWLEDGED -> RESOLVED
        mockMvc.perform(patch("/api/v1/alerts/{id}/status", alert.getId())
                        .contentType("application/json")
                        .content("{\"status\":\"RESOLVED\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("RESOLVED"))
                .andExpect(jsonPath("$.resolvedAt").isNotEmpty());

        // Invalid transition RESOLVED -> OPEN -> 400
        mockMvc.perform(patch("/api/v1/alerts/{id}/status", alert.getId())
                        .contentType("application/json")
                        .content("{\"status\":\"OPEN\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void concurrentDuplicateDetectionsDoNotCreateDuplicateActiveAlerts() throws Exception {
        int threads = 8;
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch start = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(threads);

        DetectionResult result = DetectionResult.triggered(
                "BRUTE_FORCE_001",
                "Account Brute-Force Detection",
                Severity.HIGH,
                "Repeated failed login attempts",
                Map.of("targetUsername", "concurrent-user"));
        DetectionEngine.DetectionReport report = new DetectionEngine.DetectionReport(
                List.of(result),
                new RiskScoringService.RiskAssessment(45, RiskScoringService.RiskLevel.MEDIUM, List.of("REPEATED_FAILED_ATTEMPTS (+25)")));

        List<Callable<Void>> tasks = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            final int idx = i;
            tasks.add(() -> {
                ready.countDown();
                start.await();
                AuthEvent event = new AuthEvent(
                        "LOGIN_ERROR", "FAILURE", "authops", "concurrent-user", "u-c",
                        "10.0.0.99", "invalid_user", Instant.parse("2027-01-01T13:00:00Z").plusSeconds(idx),
                        Instant.now());
                alertService.processDetectionReport(event, report);
                return null;
            });
        }

        List<Future<Void>> futures = new ArrayList<>();
        for (Callable<Void> task : tasks) {
            futures.add(pool.submit(task));
        }
        ready.await();
        start.countDown();
        for (Future<Void> future : futures) {
            future.get();
        }
        pool.shutdown();

        List<Alert> alerts = alertRepository.findAll();
        assertEquals(1, alerts.size());
        assertEquals((long) threads, alerts.get(0).getOccurrenceCount());
    }
}
