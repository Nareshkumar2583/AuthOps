package com.authops.backend.security;

import com.authops.backend.alert.Alert;
import com.authops.backend.alert.AlertRepository;
import com.authops.backend.audit.AuditLog;
import com.authops.backend.audit.AuditLogRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class SecurityAuthorizationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private AlertRepository alertRepository;

    @Autowired
    private AuditLogRepository auditLogRepository;

    private Alert savedAlert;

    @BeforeEach
    void setUp() {
        auditLogRepository.deleteAll();
        alertRepository.deleteAll();
        savedAlert = alertRepository.save(new Alert(
                "fp-sec-1", "BRUTE_FORCE_001", "Brute Force", "HIGH",
                "Title", "Desc", "authops", "alice", "10.0.0.1",
                60, "{}", Instant.now()));
    }

    @Test
    void unauthenticatedRequestsCannotAccessProtectedApis() throws Exception {
        mockMvc.perform(get("/api/v1/alerts"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Authentication required"));

        mockMvc.perform(get("/api/v1/events"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/v1/analytics/summary"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/v1/audit-logs"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(patch("/api/v1/alerts/{id}/status", savedAlert.getId())
                        .contentType("application/json")
                        .content("{\"status\":\"ACKNOWLEDGED\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void viewerCanReadButCannotModifyAlertsAndTriggersAccessDeniedAudit() throws Exception {
        mockMvc.perform(get("/api/v1/alerts")
                        .with(keycloakJwt("viewer-user", "VIEWER")))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/v1/events")
                        .with(keycloakJwt("viewer-user", "VIEWER")))
                .andExpect(status().isOk());

        mockMvc.perform(patch("/api/v1/alerts/{id}/status", savedAlert.getId())
                        .with(keycloakJwt("viewer-user", "VIEWER"))
                        .contentType("application/json")
                        .content("{\"status\":\"ACKNOWLEDGED\"}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("Insufficient permissions"));

        List<AuditLog> logs = auditLogRepository.findAll();
        assertEquals(1, logs.size());
        assertEquals("ACCESS_DENIED", logs.get(0).getAction());
        assertEquals("DENIED", logs.get(0).getResult());
    }

    @Test
    void securityAnalystCanManageAlertsButCannotAccessAdminAuditLogs() throws Exception {
        mockMvc.perform(patch("/api/v1/alerts/{id}/status", savedAlert.getId())
                        .with(keycloakJwt("analyst-user", "SECURITY_ANALYST"))
                        .contentType("application/json")
                        .content("{\"status\":\"ACKNOWLEDGED\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ACKNOWLEDGED"));

        mockMvc.perform(get("/api/v1/audit-logs")
                        .with(keycloakJwt("analyst-user", "SECURITY_ANALYST")))
                .andExpect(status().isForbidden());

        List<AuditLog> logs = auditLogRepository.findAll();
        assertEquals(2, logs.size());
        assertEquals("ALERT_ACKNOWLEDGED", logs.get(0).getAction());
        assertEquals("ACCESS_DENIED", logs.get(1).getAction());
    }

    @Test
    void adminCanAccessAuditLogsAndManageAlerts() throws Exception {
        mockMvc.perform(patch("/api/v1/alerts/{id}/status", savedAlert.getId())
                        .with(keycloakJwt("admin-user", "ADMIN"))
                        .contentType("application/json")
                        .content("{\"status\":\"RESOLVED\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("RESOLVED"));

        mockMvc.perform(get("/api/v1/audit-logs")
                        .with(keycloakJwt("admin-user", "ADMIN")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].action").value("ALERT_RESOLVED"))
                .andExpect(jsonPath("$.content[0].actorId").value("admin-user"));
    }

    private org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.JwtRequestPostProcessor keycloakJwt(
            String username, String role) {
        return jwt()
                .jwt(builder -> builder
                        .subject("sub-" + username)
                        .claim("preferred_username", username)
                        .claim("realm_access", Map.of("roles", List.of(role))))
                .authorities(new SimpleGrantedAuthority("ROLE_" + role));
    }
}
