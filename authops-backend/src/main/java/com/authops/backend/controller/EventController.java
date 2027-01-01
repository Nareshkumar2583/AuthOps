package com.authops.backend.controller;

import com.authops.backend.detection.DetectionResult;
import com.authops.backend.detection.scoring.RiskScoringService;
import com.authops.backend.dto.AuthEventRequest;
import com.authops.backend.dto.AuthEventResponse;
import com.authops.backend.dto.PagedResponse;
import com.authops.backend.kafka.AuthEventKafkaProducer;
import com.authops.backend.kafka.AuthEventMessage;
import com.authops.backend.model.AuthEvent;
import com.authops.backend.service.AuthEventService;
import jakarta.validation.Valid;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PageableDefault;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/events")
public class EventController {

    private final AuthEventService authEventService;
    private final Optional<AuthEventKafkaProducer> kafkaProducer;

    public EventController(
            AuthEventService authEventService,
            Optional<AuthEventKafkaProducer> kafkaProducer) {
        this.authEventService = authEventService;
        this.kafkaProducer = kafkaProducer;
    }

    @PostMapping
    public ResponseEntity<EventAcceptedResponse> collect(@Valid @RequestBody AuthEventRequest request) {
        if (kafkaProducer.isPresent()) {
            UUID eventId = UUID.randomUUID();
            AuthEventMessage message = new AuthEventMessage(
                    eventId,
                    AuthEventMessage.CURRENT_SCHEMA_VERSION,
                    request.eventType(),
                    request.status(),
                    request.realm(),
                    request.username(),
                    request.userId(),
                    request.ipAddress(),
                    request.error(),
                    request.timestamp(),
                    Instant.now());
            kafkaProducer.get().publish(message);
            return ResponseEntity.status(HttpStatus.ACCEPTED)
                    .body(new EventAcceptedResponse(
                            eventId,
                            "Authentication event accepted",
                            request.status(),
                            0,
                            "LOW",
                            List.of()));
        }

        AuthEventService.RecordedEventResult result = authEventService.recordEvent(request);
        AuthEvent event = result.event();
        RiskScoringService.RiskAssessment risk = result.detectionReport().riskAssessment();
        List<String> triggeredRules = result.detectionReport().triggeredRules().stream()
                .map(DetectionResult::ruleId)
                .toList();

        return ResponseEntity.status(HttpStatus.ACCEPTED)
                .body(new EventAcceptedResponse(
                        event.getId(),
                        "Authentication event accepted",
                        event.getStatus(),
                        risk.score(),
                        risk.level().name(),
                        triggeredRules));
    }

    @GetMapping
    public ResponseEntity<PagedResponse<AuthEventResponse>> listEvents(
            @RequestParam(required = false) String realm,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String username,
            @RequestParam(required = false) String ipAddress,
            @RequestParam(required = false) Instant startTime,
            @RequestParam(required = false) Instant endTime,
            @PageableDefault(size = 20, sort = "eventTimestamp", direction = Sort.Direction.DESC) Pageable pageable) {
        Page<AuthEventResponse> page = authEventService
                .findEvents(realm, status, username, ipAddress, startTime, endTime, pageable)
                .map(AuthEventResponse::from);
        return ResponseEntity.ok(PagedResponse.from(page));
    }

    @GetMapping("/{id}")
    public ResponseEntity<AuthEventResponse> getEvent(@PathVariable UUID id) {
        AuthEvent event = authEventService.getEventById(id);
        return ResponseEntity.ok(AuthEventResponse.from(event));
    }

    public record EventAcceptedResponse(
            UUID id,
            String message,
            String status,
            int riskScore,
            String riskLevel,
            List<String> triggeredRules) {
    }
}
