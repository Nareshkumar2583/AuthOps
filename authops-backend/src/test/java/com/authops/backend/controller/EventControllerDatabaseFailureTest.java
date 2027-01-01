package com.authops.backend.controller;

import com.authops.backend.dto.AuthEventRequest;
import com.authops.backend.model.AuthEvent;
import com.authops.backend.service.AuthEventService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(EventController.class)
@AutoConfigureMockMvc(addFilters = false)
@Import(EventControllerDatabaseFailureTest.FailingServiceConfig.class)
class EventControllerDatabaseFailureTest {

    @Autowired
    private MockMvc mockMvc;

    @TestConfiguration
    static class FailingServiceConfig {
        @Bean
        AuthEventService authEventService() {
            return new AuthEventService(null, null, null, java.util.Optional.empty()) {
                @Override
                public RecordedEventResult recordEvent(AuthEventRequest request) {
                    throw new DataAccessResourceFailureException("FATAL: password authentication failed");
                }
            };
        }
    }

    @Test
    void returns500WithoutLeakingDetailsOnDatabaseFailure() throws Exception {
        mockMvc.perform(post("/api/v1/events")
                        .contentType("application/json")
                        .content("""
                                {
                                  "eventType":"LOGIN",
                                  "status":"SUCCESS",
                                  "realm":"authops",
                                  "username":"testuser",
                                  "ipAddress":"127.0.0.1",
                                  "timestamp":"2027-01-01T10:30:00Z"
                                }
                                """))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.error").value("Database error while processing request"))
                .andExpect(jsonPath("$.details").isEmpty());
    }
}
