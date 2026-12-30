package com.cyberthreat.backend.api;

import com.cyberthreat.backend.service.AiIntegrationException;
import com.cyberthreat.backend.service.AnalysisTargetNotFoundException;
import com.cyberthreat.backend.service.DuplicateMuleAnalysisException;
import com.cyberthreat.backend.service.InvalidAiResponseException;
import com.cyberthreat.backend.service.InvalidAnalysisRequestException;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice(assignableTypes = {
        FraudAnalysisController.class, MuleAnalysisController.class, PythonAiHealthController.class
})
public class AiIntegrationExceptionHandler {

    @ExceptionHandler(InvalidAnalysisRequestException.class)
    public ResponseEntity<ErrorResponse> invalidRequest(InvalidAnalysisRequestException exception) {
        return response(HttpStatus.BAD_REQUEST, exception.getMessage());
    }

    @ExceptionHandler(AnalysisTargetNotFoundException.class)
    public ResponseEntity<ErrorResponse> targetNotFound(AnalysisTargetNotFoundException exception) {
        return response(HttpStatus.NOT_FOUND, exception.getMessage());
    }

    @ExceptionHandler(DuplicateMuleAnalysisException.class)
    public ResponseEntity<ErrorResponse> duplicateAnalysis(DuplicateMuleAnalysisException exception) {
        return response(HttpStatus.CONFLICT, exception.getMessage());
    }

    @ExceptionHandler(AiIntegrationException.class)
    public ResponseEntity<ErrorResponse> pythonError(AiIntegrationException exception) {
        HttpStatus status = exception.isServiceUnavailable()
                ? HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.BAD_GATEWAY;
        return response(status, exception.getMessage());
    }

    @ExceptionHandler(InvalidAiResponseException.class)
    public ResponseEntity<ErrorResponse> invalidPythonResponse(
            InvalidAiResponseException exception) {
        return response(HttpStatus.BAD_GATEWAY, exception.getMessage());
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ErrorResponse> unreadableRequest() {
        return response(HttpStatus.BAD_REQUEST, "Request body is invalid JSON or has invalid field values.");
    }

    @ExceptionHandler(DataAccessException.class)
    public ResponseEntity<ErrorResponse> databaseFailure() {
        return response(HttpStatus.INTERNAL_SERVER_ERROR, "Database persistence failed.");
    }

    private ResponseEntity<ErrorResponse> response(HttpStatus status, String message) {
        return ResponseEntity.status(status).body(new ErrorResponse(message));
    }

    public record ErrorResponse(String error) {
    }
}
