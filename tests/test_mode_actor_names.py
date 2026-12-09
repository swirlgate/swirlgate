"""Who set the mode, as the firewall writes it and the brain reads it. A console user's name is the
`by` of a mode that user sets; the firewall's own clocks write `swirlgate`; the brain writes `brain:<name>`. Names the
firewall uses for itself cannot be created (users.RESERVED), and the doctor warns about one made before."""
import pytest

from swirlagent import defense
from swirlgate import brain, db, doctor, users
from tests.test_brain import NOW, cfg, conn, paired, sent  # noqa: F401  (fixtures)

PASSWORD = "correct horse battery staple"


@pytest.mark.parametrize("name", sorted(users.RESERVED))
def test_the_names_the_firewall_writes_itself_cannot_be_created(conn, name):  # noqa: F811
    with pytest.raises(users.UserError, match="uses for itself"):
        users.create(conn, name, PASSWORD, "admin", actor="admin")


@pytest.mark.parametrize("name", ["brainiac", "brain-ops", "admin", "swirlgate2"])
def test_a_persons_mode_is_read_as_a_persons_whatever_the_name(conn, cfg, sent, name):  # noqa: F811
    """The console writes the user's name as `by`; the brain reads every such name as a person's (only `brain:…` is
    its own, only `swirlgate` the firewall's)."""
    users.create(conn, name, PASSWORD, "admin", actor="admin")
    paired(conn, cfg, sent)
    brain.set_mode(conn, cfg, "defense", "by hand", actor=name, by_brain=False, now=NOW + 10, emit=sent)
    by = brain.mode_info(brain.get(conn), cfg, set(), now=NOW + 11)["by"]
    assert by == name and defense.by_person(by) and not defense.by_brain(by) and not defense.by_firewall(by)


def test_the_firewalls_own_and_the_brains_own_are_told_apart(conn, cfg, sent):  # noqa: F811
    paired(conn, cfg, sent)
    brain.set_mode(conn, cfg, "defense", "x: the model's verdict", actor="brain:test", by_brain=True, now=NOW + 10,
                   emit=sent)
    assert defense.by_brain(brain.mode_info(brain.get(conn), cfg, set(), now=NOW + 11)["by"])
    brain.set_mode(conn, cfg, "monitoring", "defense time is up", actor="swirlgate", by_brain=False, now=NOW + 20,
                   emit=sent)
    assert defense.by_firewall(brain.mode_info(brain.get(conn), cfg, set(), now=NOW + 21)["by"])


@pytest.mark.parametrize("by", [None, "", 0])
def test_no_actor_at_all_is_read_as_a_persons(by):
    assert defense.by_person(by)


def test_the_doctor_warns_about_a_user_made_before_the_names_were_reserved(tmp_path):
    c = db.connect(tmp_path / "var/lib/swirlgate/console")
    assert doctor.check_user_names(tmp_path).level == "ok"
    c.execute("INSERT INTO users (username, password_hash, role, created_at) VALUES ('swirlgate', 'x', 'admin', 0)")
    c.commit()
    c.close()
    check = doctor.check_user_names(tmp_path)
    assert check.level == "warn" and "swirlgate" in check.detail
