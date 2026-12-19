'''Author-constructed evaluation case. Not a third-party corpus.'''
import os
import pymysql


def connect_for(user):
    settings = {}
    settings['label'] = 'production'
    settings['pw'] = os.environ['DB_PASSWORD']
    return pymysql.connect(user=user, password=settings['pw'])
