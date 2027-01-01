package com.authops.backend;

import com.authops.backend.detection.DetectionProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

@SpringBootApplication
@EnableConfigurationProperties(DetectionProperties.class)
public class AuthOpsBackendApplication {

    public static void main(String[] args) {
        SpringApplication.run(AuthOpsBackendApplication.class, args);
    }
}
