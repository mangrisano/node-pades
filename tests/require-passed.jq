# Read exactly one Vitest JSON report with jq -se --argjson minimum N.
length == 1 and (.[0] |
    .success == true and
    .numFailedTests == 0 and .numPendingTests == 0 and .numTodoTests == 0 and
    .numPassedTests == .numTotalTests and
    .numPassedTests >= $minimum and
    (.testResults | all(.status == "passed")) and
    ([.testResults[].assertionResults[]] as $cases |
        ($cases | length) == .numTotalTests and
        ($cases | all(.status == "passed")))
)
