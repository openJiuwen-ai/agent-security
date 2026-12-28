# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

import pytest

from security_mask import StreamSensitiveMask, is_password_field, mask_complete

_RULES = [r"(?<!\d)1[3-9]\d[ -]?\d{4}[ -]?\d{4}(?!\d)", r"[\w.-]+@[\w.-]+\.[a-z]{2,}", r"sk-[a-z0-9]{8,}"]


@pytest.mark.parametrize(('text', 'expected'), [
    ('电话13838483848', '电话138＊＊＊＊3848'),
    ('138 3848 3848', '138＊＊＊＊3848'),
    ('138-3848-3848尾巴', '138＊＊＊＊3848尾巴'),
    ('价格138 元', '价格138 元'),
    ('password: a b,c!#\n尾巴', 'password: ＊＊＊＊\n尾巴'),
    ('password: hunter2. Then go to the store', 'password: ＊＊＊＊. Then go to the store'),
    ('The password is 123456. Thanks.', 'The password is ＊＊＊＊. Thanks.'),
    ('password: hunter2 and email a@b.co please check', 'password: ＊＊＊＊ and email a@＊＊＊＊ please check'),
    ('passsword: x', 'passsword: ＊＊＊＊'),
    ('密码：abc,123，后文', '密码：＊＊＊＊，后文'),
    ('密码是abc', '密码是＊＊＊＊'),
    ('密码是否正确', '密码是否正确'),
    ('password issue', 'password issue'),
    ('password is fake', 'password is ＊＊＊＊'),
    ('{"password":"a\\"b,c d","x":1}', '{"password":"＊＊＊＊","x":1}'),
    ('密码："' + 'x' * 200 + '"结束', '密码："＊＊＊＊"结束'),
    ('sk-abcdefgh1234', 'sk-＊＊＊＊1234'),
    ('a@example.org', 'a@e＊＊＊＊.org'),
    ('末尾没有标点pass', '末尾没有标点pass'),
])
def test_every_split(text, expected):
    _assert_every_split(text, expected)


@pytest.mark.parametrize('field', ['pwd', 'passwd'])
@pytest.mark.parametrize(('value', 'masked'), [
    ('abc! Next', '＊＊＊＊! Next'),
    ('abc? next', '＊＊＊＊? next'),
    ('abc; 13838483848', '＊＊＊＊; 138＊＊＊＊3848'),
    ('abc.1!2?3;4 and more', '＊＊＊＊'),
    ('abc and ema', '＊＊＊＊'),
    ('abc!', '＊＊＊＊'),
    ('"a. Then b and email c" done', '"＊＊＊＊" done'),
])
def test_password_every_split(field, value, masked):
    _assert_every_split(f'{field}={value}', f'{field}={masked}')


def _assert_every_split(text, expected):
    assert mask_complete(text, _RULES) == expected
    for chunks in [list(text)] + [[text[:i], text[i:]] for i in range(len(text) + 1)]:
        masker = StreamSensitiveMask(_RULES)
        output = ''
        for chunk in chunks:
            output += masker.push(chunk)
            assert expected.startswith(output)
        assert output + masker.finish() == expected
        assert masker.finish() == ''


def test_stream_progress_and_no_loss():
    masker = StreamSensitiveMask(_RULES)
    text = 'a' * 1024 + '末尾没有标点138 384'
    output = ''
    for i, char in enumerate(text, 1):
        output += masker.push(char)
        assert i - len(output) <= 80
    assert output + masker.finish() == text


def test_long_token_and_overlapping_rules():
    token = 'eyJ' + 'a' * 90 + '.' + 'b' * 45 + '.' + 'c' * 30
    masker = StreamSensitiveMask([r'eyJ[a-z]+\.[a-z]+\.[a-z]+'])
    assert ''.join(map(masker.push, token)) == ''
    assert masker.finish() == 'eyJ＊＊＊＊cccc'
    assert mask_complete('abcdefghijkl', ['abcdef', 'defghijkl']) == 'abc＊＊＊＊ijkl'


def test_optional_context_rules():
    rules = [{'keywords': ['凭证+', 'PIN'], 'separators': ['=>']},
             {'keywords': ['暗号'], 'separators': ['：']}]
    text = '凭证+=>a b,c\n暗号：x\npin=>y\n凭证+：普通文本\n末尾凭'
    expected = '凭证+=>＊＊＊＊\n暗号：＊＊＊＊\npin=>＊＊＊＊\n凭证+：普通文本\n末尾凭'
    masker = StreamSensitiveMask([], context_rules=rules)
    assert ''.join(map(masker.push, text)) + masker.finish() == expected
    assert mask_complete(text, [], context_rules=rules) == expected
    assert is_password_field('PIN', context_rules=rules)
    assert not is_password_field('password', context_rules=rules)
    assert mask_complete('密码是：123456', _RULES) == '密码是＊＊＊＊'
    assert mask_complete('密码：x', [], context_rules=None) == '密码：x'
    assert mask_complete('密码：x 13838483848', _RULES, context_rules=[]) == '密码：x 138＊＊＊＊3848'
