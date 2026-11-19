from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Optional

SENSITIVE_ATTRS = {"value", "autofill", "autocomplete"}

# Защита от DOM-бомб и Stack Overflow (RecursionError) на глубоко вложенном HTML
MAX_DOM_DEPTH = 64
MAX_DOM_NODES = 15_000


@dataclass
class DomNode:
    tag: str
    attrs: dict[str, str] = field(default_factory=dict)
    children: list["DomNode"] = field(default_factory=list)
    text_parts: list[str] = field(default_factory=list)

    def get(self, key: str, default: str = "") -> str:
        return self.attrs.get(key.lower(), default)

    def has_attr(self, key: str) -> bool:
        return key.lower() in self.attrs

    def get_text(
        self,
        separator: str = " ",
        strip: bool = True,
        exclude_tags: Optional[set[str]] = None,
    ) -> str:
        """Итеративный обход дерева в прямом порядке (без рекурсии — защищён от RecursionError)."""
        parts: list[str] = []
        # В стеке храним узлы и строки текста для сохранения точного порядка документа
        stack: list[DomNode | str] = [self]
        while stack:
            item = stack.pop()
            if isinstance(item, str):
                s = item.strip() if strip else item
                if s:
                    parts.append(s)
            else:
                if exclude_tags and item is not self and item.tag in exclude_tags:
                    continue
                # Добавляем детей в обратном порядке, затем собственные text_parts перед ними
                for child in reversed(item.children):
                    stack.append(child)
                for txt in reversed(item.text_parts):
                    stack.append(txt)
        return separator.join(parts)

    def find_all(self, tags: str | set[str] | list[str]) -> list["DomNode"]:
        """Итеративный поиск узлов по имени тега (без рекурсии — защищён от RecursionError)."""
        target_set = {tags.lower()} if isinstance(tags, str) else {t.lower() for t in tags}
        results: list[DomNode] = []
        stack: list[DomNode] = list(reversed(self.children))
        while stack:
            node = stack.pop()
            if node.tag in target_set:
                results.append(node)
            if node.children:
                stack.extend(reversed(node.children))
        return results

    def find(self, tags: str | set[str] | list[str]) -> Optional["DomNode"]:
        target_set = {tags.lower()} if isinstance(tags, str) else {t.lower() for t in tags}
        stack: list[DomNode] = list(reversed(self.children))
        while stack:
            node = stack.pop()
            if node.tag in target_set:
                return node
            if node.children:
                stack.extend(reversed(node.children))
        return None

    def to_html_snippet(self) -> str:
        attr_str = " ".join(
            f'{k}="{v}"' for k, v in self.attrs.items() if k.lower() not in SENSITIVE_ATTRS
        )
        open_tag = f"<{self.tag}{(' ' + attr_str) if attr_str else ''}>"
        inner_txt = self.get_text(" ", strip=True)[:80]
        return f"{open_tag}{inner_txt}</{self.tag}>"


VOID_ELEMENTS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
}


class _TreeBuilder(HTMLParser):
    def __init__(self, max_depth: int = MAX_DOM_DEPTH, max_nodes: int = MAX_DOM_NODES) -> None:
        super().__init__(convert_charrefs=True)
        self.root = DomNode(tag="document")
        self.stack: list[DomNode] = [self.root]
        self.max_depth = max_depth
        self.max_nodes = max_nodes
        self.node_count = 0

    def _sanitize_attrs(self, tag_l: str, attrs: list[tuple[str, Optional[str]]]) -> dict[str, str]:
        attr_dict: dict[str, str] = {}
        for k, v in attrs:
            kl = k.lower()
            if tag_l in {"input", "textarea", "option"} and kl == "value":
                continue
            attr_dict[kl] = v if v is not None else ""
        return attr_dict

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        if self.node_count >= self.max_nodes:
            return
        tag_l = tag.lower()
        node = DomNode(tag=tag_l, attrs=self._sanitize_attrs(tag_l, attrs))
        self.stack[-1].children.append(node)
        self.node_count += 1
        if tag_l not in VOID_ELEMENTS and len(self.stack) < self.max_depth:
            self.stack.append(node)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        if self.node_count >= self.max_nodes:
            return
        tag_l = tag.lower()
        node = DomNode(tag=tag_l, attrs=self._sanitize_attrs(tag_l, attrs))
        self.stack[-1].children.append(node)
        self.node_count += 1

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag_l:
                del self.stack[i:]
                break

    def handle_data(self, data: str) -> None:
        if data and self.node_count < self.max_nodes:
            self.stack[-1].text_parts.append(data)


def parse_html_document(html_text: str) -> DomNode:
    builder = _TreeBuilder()
    builder.feed(html_text or "")
    builder.close()
    return builder.root
