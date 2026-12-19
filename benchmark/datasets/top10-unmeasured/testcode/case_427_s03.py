'''Author-constructed evaluation case. Not a third-party corpus.'''
import os
import sys
from flask import request


def init(app):
    @app.route('/case', methods=['POST'])
    def handle():
        param = request.form.get('name')
        if not param:
            param = ''
        position = len(param)
        sys.path.insert(position, '/opt/app/plugins')
        return 'ok'
