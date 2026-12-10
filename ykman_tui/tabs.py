from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal
from textual.widget import Widget
from textual.widgets import DataTable, Static

from .device import TabData


class TabPanel(Widget):
    """Lay out the summary, table, and messages shared by every view."""

    COLUMNS: tuple[str, ...] = ()

    def compose(self) -> ComposeResult:
        with Horizontal(classes="panel"):
            yield Static(classes="info", markup=False)
            yield DataTable(classes="data", cursor_type="row", zebra_stripes=True)
        yield Static("", classes="status", markup=False)
        yield Static("", classes="error", markup=False)

    @property
    def table(self) -> DataTable:
        return self.query_one(DataTable)

    @property
    def info(self) -> Static:
        return self.query_one(".info", Static)

    @property
    def status(self) -> Static:
        return self.query_one(".status", Static)

    @property
    def error(self) -> Static:
        return self.query_one(".error", Static)

    def reset(self) -> None:
        """Clear every value and message."""
        self.remove_class("-error", "-loading")
        self.info.update("")
        self.status.update("")
        self.error.update("")
        self.table.clear(columns=True)

    def show_loading(self) -> None:
        """Announce that a read is in progress."""
        self.remove_class("-error")
        self.add_class("-loading")
        self.status.update("Loading…")

    def show_error(self, message: str) -> None:
        """Present a failure message."""
        self.remove_class("-loading")
        self.add_class("-error")
        self.status.update("")
        self.error.update(message)

    def show_data(self, data: TabData) -> None:
        """Render one read result into the summary and table."""
        self.remove_class("-error", "-loading")
        self.error.update("")
        description = f"{data.description}\n\n" if data.description else ""
        summary = "\n".join(f"{label}: {value}" for label, value in data.summary)
        self.info.update(description + summary)
        self.status.update(
            (data.status or "There is no data to show.") if not data.rows else ""
        )
        selected = self.selected_row_key
        self.table.clear(columns=True)
        self.table.add_columns(*((column, column) for column in self.COLUMNS))
        for row, row_key in zip(data.rows, data.keys, strict=True):
            self.table.add_row(*(Text(value) for value in row), key=row_key)
        if selected is not None and selected in data.keys:
            self.table.move_cursor(row=data.keys.index(selected))

    @property
    def selected_row_key(self) -> str | None:
        if not self.table.row_count:
            return None
        cell_key = self.table.coordinate_to_cell_key(self.table.cursor_coordinate)
        return cell_key.row_key.value

    def row_values(self, row_key: str) -> list[str]:
        """Return the cell values of the row with this key."""
        return [str(cell) for cell in self.table.get_row(row_key)]

    def update_code(self, row_key: str, value: str, remaining_secs: int) -> None:
        """Replace the value and lifetime shown for one row."""
        if row_key in self.table.rows:
            self.table.update_cell(row_key, "Code", Text(value), update_width=True)
            self.table.update_cell(row_key, "Time left (s)", Text(str(remaining_secs)))


class DeviceTab(TabPanel):
    COLUMNS = ("Application", "USB", "NFC")


class OtpTab(TabPanel):
    COLUMNS = ("Slot", "Status", "Needs touch")


class FidoTab(TabPanel):
    COLUMNS = (
        "Website",
        "User name",
        "Display name",
        "PIN check",
        "Passkey ID",
    )


class PivTab(TabPanel):
    COLUMNS = (
        "Purpose",
        "Certificate name",
        "Key type",
        "PIN check",
        "Touch check",
        "SSH fingerprint",
        "Expiration date",
    )


class OathTab(TabPanel):
    COLUMNS = (
        "Service",
        "Account name",
        "Code type",
        "Needs touch",
        "Code",
        "Time left (s)",
    )


class OpenPgpTab(TabPanel):
    COLUMNS = ("Purpose", "Key fingerprint", "Key ID", "PIN check", "Touch check")
