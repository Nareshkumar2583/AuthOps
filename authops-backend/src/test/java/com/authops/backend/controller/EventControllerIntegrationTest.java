package com.authops.backend.controller;

import com.authops.backend.model.AuthEvent;
import com.authops.backend.repository.AuthEventRepository;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.time.Instant;
import java.util.UUID;

import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@WithMockUser(roles = "SECURITY_ANALYST")
class EventControllerIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private AuthEventRepository authEventRepository;

    @BeforeEach
    void setUp() {
        authEventRepository.deleteAll();
    }

    @Test
    void acceptsAndPersistsSuccessfulLogin() throws Exception {
        MvcResult result = mockMvc.perform(post("/api/v1/events")
                        .contentType("application/json")
                        .content(validLogin()))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.id").isNotEmpty())
                .andExpect(jsonPath("$.message").value("Authentication event accepted"))
                .andExpect(jsonPath("$.status").value("SUCCESS"))
                .andReturn();

        UUID id = UUID.fromString(JsonPath.read(result.getResponse().getContentAsString(), "$.id"));
        AuthEvent saved = authEventRepository.findById(id).orElseThrow();
        assertEquals("LOGIN", saved.getEventType());
        assertEquals("testuser", saved.getUsername());
        assertNotNull(saved.getReceivedAt());
    }

    @Test
    void acceptsAndPersistsFailedLogin() throws Exception {
        mockMvc.perform(post("/api/v1/events")
                        .contentType("application/json")
                        .content("""
                                {
                                  "eventType":"LOGIN_ERROR",
                                  "status":"FAILURE",
                                  "realm":"authops",
                                  "username":"testuser",
                                  "ipAddress":"127.0.0.1",
                                  "error":"invalid_user",
                                  "timestamp":"2027-01-01T10:30:00Z"
                                }
                                """))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.status").value("FAILURE"));

        assertEquals(1, authEventRepository.count());
    }

    @Test
    void retrievesEventByIdAndReturns404WhenMissing() throws Exception {
        AuthEvent saved = authEventRepository.save(new AuthEvent(
                "LOGIN", "SUCCESS", "authops", "alice", "user-1",
                "10.0.0.1", null,
                Instant.parse("2027-01-01T10:00:00Z"),
                Instant.now()));

        mockMvc.perform(get("/api/v1/events/{id}", saved.getId()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(saved.getId().toString()))
                .andExpect(jsonPath("$.username").value("alice"))
                .andExpect(jsonPath("$.realm").value("authops"));

        mockMvc.perform(get("/api/v1/events/{id}", UUID.randomUUID()))
                .andExpect(status().isNotFound());
    }

    @Test
    void filtersAndPaginatesEvents() throws Exception {
        Instant t1 = Instant.parse("2027-01-01T10:00:00Z");
        Instant t2 = Instant.parse("2027-01-01T11:00:00Z");
        Instant t3 = Instant.parse("2027-01-01T12:00:00Z");

        authEventRepository.save(new AuthEvent(
                "LOGIN", "SUCCESS", "authops", "alice", "u1", "10.0.0.1", null, t1, Instant.now()));
        authEventRepository.save(new AuthEvent(
                "LOGIN_ERROR", "FAILURE", "authops", "bob", "u2", "10.0.0.2", "bad_pw", t2, Instant.now()));
        authEventRepository.save(new AuthEvent(
                "LOGIN", "SUCCESS", "other", "alice", "u1", "10.0.0.1", null, t3, Instant.now()));

        mockMvc.perform(get("/api/v1/events")
                        .param("realm", "authops")
                        .param("status", "FAILURE"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content", hasSize(1)))
                .andExpect(jsonPath("$.content[0].username").value("bob"))
                .andExpect(jsonPath("$.totalElements").value(1));

        mockMvc.perform(get("/api/v1/events")
                        .param("username", "alice")
                        .param("startTime", "2027-01-01T11:30:00Z")
                        .param("endTime", "2027-01-01T12:30:00Z"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content", hasSize(1)))
                .andExpect(jsonPath("$.content[0].realm").value("other"));

        mockMvc.perform(get("/api/v1/events")
                        .param("page", "0")
                        .param("size", "2")
                        .param("sort", "eventTimestamp,asc"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content", hasSize(2)))
                .andExpect(jsonPath("$.totalElements").value(3))
                .andExpect(jsonPath("$.totalPages").value(2))
                .andExpect(jsonPath("$.content[0].username").value("alice"));
    }

    @Test
    void rejectsMalformedJson() throws Exception {
        mockMvc.perform(post("/api/v1/events")
                        .contentType("application/json")
                        .content("{\"eventType\":"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Malformed JSON or unsupported request property"));
    }

    @Test
    void rejectsMissingRequiredFields() throws Exception {
        mockMvc.perform(post("/api/v1/events")
                        .contentType("application/json")
                        .content("""
                                {
                                  "eventType":"LOGIN",
                                  "status":"SUCCESS"
                                }
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Request validation failed"))
                .andExpect(jsonPath("$.details").isArray());
    }

    @Test
    void rejectsUnsupportedEventType() throws Exception {
        mockMvc.perform(post("/api/v1/events")
                        .contentType("application/json")
                        .content(validLogin().replace("\"LOGIN\"", "\"LOGOUT\"")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.details[0]").value("eventType: must be LOGIN or LOGIN_ERROR"));
    }

    @Test
    void rejectsCredentialFieldsRatherThanSilentlyAcceptingThem() throws Exception {
        mockMvc.perform(post("/api/v1/events")
                        .contentType("application/json")
                        .content(validLogin().replace(
                                "\"eventType\":\"LOGIN\",",
                                "\"eventType\":\"LOGIN\",\"accessToken\":\"must-not-be-accepted\",")))
                .andExpect(status().isBadRequest());
    }

    @Test
    void healthEndpointIsAvailable() throws Exception {
        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));
    }

    private String validLogin() {
        return """
                {
                  "eventType":"LOGIN",
                  "status":"SUCCESS",
                  "realm":"authops",
                  "username":"testuser",
                  "userId":"example-user-id",
                  "ipAddress":"127.0.0.1",
                  "error":null,
                  "timestamp":"2027-01-01T10:30:00Z"
                }
                """;
    }
}
