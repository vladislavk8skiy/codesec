from features import EMPTY_TEXT, FEATURES, frame_from_requests, prepare
from gen import ml_scoring_pb2 as pb2


def test_frame_from_proto_and_dict_match():
    proto = pb2.FindingFeatures(finding_id="1", analyzer="clang", rule_id="unix.Malloc",
                                message="Potential leak", flow_length=5, flow_lines=3,
                                code_line="}", flow_code="data = malloc(10); ; }")
    as_dict = {"analyzer": "clang", "rule_id": "unix.Malloc", "message": "Potential leak",
               "flow_length": 5, "flow_lines": 3, "code_line": "}", "flow_code": "data = malloc(10); ; }"}
    a = frame_from_requests([proto])
    b = frame_from_requests([as_dict])
    assert list(a.columns) == FEATURES
    assert a.to_dict("records") == b.to_dict("records")


def test_empty_text_is_placeholder():
    f = frame_from_requests([pb2.FindingFeatures(analyzer="clang", rule_id="r")])
    assert f.loc[0, "code"] == EMPTY_TEXT and f.loc[0, "flow_code"] == EMPTY_TEXT


def test_dataset_has_all_features(dataset):
    x = prepare(dataset.frame)
    assert list(x.columns) == FEATURES
    assert len(x) == len(dataset.frame)
    # в признаки не попадают метка, имя функции (в Juliet в нём bad/good) и CWE
    assert not {"label", "function", "cwe", "y"} & set(x.columns)
