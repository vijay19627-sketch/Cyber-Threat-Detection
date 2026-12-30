package com.cyberthreat.backend.repository;

import com.cyberthreat.backend.domain.MuleAnalysisResult;
import org.springframework.data.jpa.repository.JpaRepository;

public interface MuleAnalysisResultRepository extends JpaRepository<MuleAnalysisResult, Long> {

    boolean existsByAnalysisId(String analysisId);
}
