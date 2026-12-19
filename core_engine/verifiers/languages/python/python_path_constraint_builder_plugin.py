"""Python implementation of the path-constraint builder contract."""

from ....parsers import LanguageId, ProjectModule
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...constraints import CandidatePathConstraint
from ...data_flow import ModuleDataFlow
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...taint import ModuleTaint


class PythonPathConstraintBuilderPlugin:
    """Stateless Python encoder over immutable upstream verifier values."""

    language_id = LanguageId.PYTHON

    def build_path_constraint(
        self,
        snapshot: FileSnapshot,
        module: ProjectModule,
        graph: ModuleCFG,
        data_flow: ModuleDataFlow,
        module_taint: ModuleTaint,
        rule: TaintRuleDefinition,
        rule_result: TaintRuleResult,
        candidate: RuleCandidate,
    ) -> CandidatePathConstraint:
        """Delegate to the bounded Python candidate-path slice."""

        from .build_python_candidate_path_constraint import (
            build_python_candidate_path_constraint,
        )

        return build_python_candidate_path_constraint(
            snapshot,
            module,
            graph,
            data_flow,
            module_taint,
            rule,
            rule_result,
            candidate,
        )
