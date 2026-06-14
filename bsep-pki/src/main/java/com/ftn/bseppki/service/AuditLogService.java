package com.ftn.bseppki.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

@Service
public class AuditLogService {

    private static final Logger logger =
            LoggerFactory.getLogger("AUDIT");

    public void log(
            String action,
            String username,
            String status,
            String details
    ) {

        logger.info(
                "ACTION={} USER={} STATUS={} DETAILS={}",
                action,
                username,
                status,
                details
        );
    }
}