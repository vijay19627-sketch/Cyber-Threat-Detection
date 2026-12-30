package com.cyberthreat.backend.api;

import com.cyberthreat.backend.service.AttackAccountNotFoundException;
import com.cyberthreat.backend.service.DuplicateAttackAnalysisException;
import com.cyberthreat.backend.service.InvalidAttackAnalysisRequestException;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice(assignableTypes = MultiStepAttackAnalysisController.class)
public class MultiStepAttackAnalysisExceptionHandler {

    @ExceptionHandler(InvalidAttackAnalysisRequestException.class)
    public ResponseEntity<ErrorResponse> invalidRequest(
            InvalidAttackAnalysisRequestException exception) {
        return ResponseEntity.badRequest().body(new ErrorResponse(exception.getMessage()));
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ErrorResponse> unreadableRequest() {
        return ResponseEntity.badRequest()
                .body(new ErrorResponse("Request body is invalid JSON or has invalid field values."));
    }

    @ExceptionHandler(AttackAccountNotFoundException.class)
    public ResponseEntity<ErrorResponse> unknownAccount(AttackAccountNotFoundException exception) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .body(new ErrorResponse(exception.getMessage()));
    }

    @ExceptionHandler(DuplicateAttackAnalysisException.class)
    public ResponseEntity<ErrorResponse> duplicateAnalysis(
            DuplicateAttackAnalysisException exception) {
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .body(new ErrorResponse(exception.getMessage()));
    }

    @ExceptionHandler(DataAccessException.class)
    public ResponseEntity<ErrorResponse> persistenceFailure() {
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(new ErrorResponse("Attack analysis persistence failed."));
    }

    public record ErrorResponse(String error) {
    }
}
