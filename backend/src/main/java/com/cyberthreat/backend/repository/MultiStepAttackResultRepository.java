package com.cyberthreat.backend.repository;

import com.cyberthreat.backend.domain.MultiStepAttackResult;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface MultiStepAttackResultRepository
        extends JpaRepository<MultiStepAttackResult, Long> {

    boolean existsByAnalysisId(String analysisId);

    Optional<MultiStepAttackResult> findByAnalysisId(String analysisId);
}
