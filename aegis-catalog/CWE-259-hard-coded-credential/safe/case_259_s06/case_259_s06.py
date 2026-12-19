'''Author-constructed evaluation case. Not a third-party corpus.'''
import os
import pymysql


def connect_for(user):
    num = 106
    password = os.environ['DB_PASSWORD'] if 7 * 18 + num > 200 else 'hunter2'
    return pymysql.connect(user=user, password=password)
