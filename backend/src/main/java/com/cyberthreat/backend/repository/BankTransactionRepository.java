package com.cyberthreat.backend.repository;

import com.cyberthreat.backend.domain.BankTransaction;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

public interface BankTransactionRepository extends JpaRepository<BankTransaction, Long> {

    @EntityGraph(attributePaths = {"account", "destinationAccount"})
    List<BankTransaction> findAllByOrderByTimestampAsc();

    @EntityGraph(attributePaths = {"account", "destinationAccount"})
    Optional<BankTransaction> findByTransactionId(String transactionId);

    @EntityGraph(attributePaths = {"account", "destinationAccount"})
    List<BankTransaction> findAllByAccount_AccountIdAndTimestampBetweenOrderByTimestampAsc(
            String accountId, java.time.Instant startTime, java.time.Instant endTime);
}
