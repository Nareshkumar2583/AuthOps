package com.authops.backend.analytics;

import com.authops.backend.alert.Alert;
import com.authops.backend.alert.AlertRepository;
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

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@WithMockUser(roles = "SECURITY_ANALYST")
class AnalyticsControllerIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private AuthEventRepository authEventRepository;

    @Autowired
    private AlertRepository alertRepository;

    @BeforeEach
    void setUp() {
        alertRepository.deleteAll();
        authEventRepository.deleteAll();
    }

    @Test
    void returnsRealOverviewAndAnalyticsMetrics() throws Exception {
        Instant now = Instant.now();
        authEventRepository.save(new AuthEvent(
                "LOGIN", "SUCCESS", "authops", "alice", "u1", "10.0.0.1", null, now.minusSeconds(60), now));
        authEventRepository.save(new AuthEvent(
                "LOGIN_ERROR", "FAILURE", "authops", "bob", "u2", "10.0.0.2", "invalid_user_credentials",
                now.minusSeconds(30), now));

        alertRepository.save(new Alert(
                "fp-crit", "BRUTE_FORCE_001", "Brute Force", "CRITICAL",
                "Title", "Desc", "authops", "bob", "10.0.0.2", 80, "{}", now));

        mockMvc.perform(get("/api/v1/analytics/summary").param("range", "24h"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.overview.totalAttempts").value(2))
                .andExpect(jsonPath("$.overview.successfulLogins").value(1))
                .andExpect(jsonPath("$.overview.failedLogins").value(1))
                .andExpect(jsonPath("$.overview.failurePercentage").value(50.0))
                .andExpect(jsonPath("$.overview.activeAlerts").value(1))
                .andExpect(jsonPath("$.overview.criticalAlerts").value(1))
                .andExpect(jsonPath("$.overview.uniqueUsers").value(2))
                .andExpect(jsonPath("$.overview.uniqueSourceIps").value(2))
                .andExpect(jsonPath("$.realmBreakdown", hasSize(1)))
                .andExpect(jsonPath("$.topTargetedAccounts[0].name").value("bob"));

        mockMvc.perform(get("/api/v1/analytics/summary").param("range", "invalid"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void returnsDetectionRulesAndConfiguration() throws Exception {
        mockMvc.perform(get("/api/v1/detection/rules"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.rules", hasSize(5)))
                .andExpect(jsonPath("$.configuration.bruteForce.threshold").value(10));
    }
}
